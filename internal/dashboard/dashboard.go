// Package dashboard serves an authenticated HTML dashboard over the gateway's
// traffic journals and JSON policy files. It is dependency-free and runs in
// the same static container image as the proxy.
package dashboard

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"luminate/internal/store"
)

type Options struct {
	Tokens          *store.GatewayTokens
	Addr            string
	Username        string
	Password        string
	CookieSecure    bool
	providers       []identityProvider
	Stores          []StoreRef
	ReadTimeout     time.Duration
	ShutdownTimeout time.Duration
}

type StoreRef struct {
	Name string
	Path string
}

const maxDashboardRequestBody = 1 << 20

func OptionsFromEnv() (Options, error) {
	refs, err := parseStores(envStr("LUMINATE_UI_STORES", "default=/data/luminate"))
	if err != nil {
		return Options{}, err
	}
	addr := envStr("LUMINATE_UI_ADDR", "127.0.0.1:9090")
	_, _, err = net.SplitHostPort(addr)
	if err != nil {
		return Options{}, fmt.Errorf("invalid LUMINATE_UI_ADDR %q: %w", addr, err)
	}
	user := strings.TrimSpace(os.Getenv("LUMINATE_UI_USERNAME"))
	pass := os.Getenv("LUMINATE_UI_PASSWORD")
	if user == "" || strings.TrimSpace(pass) == "" || pass == "replace-with-a-separate-long-random-password" {
		return Options{}, errors.New("LUMINATE_UI_USERNAME and LUMINATE_UI_PASSWORD are required")
	}
	if strings.Contains(user, ":") {
		return Options{}, errors.New("LUMINATE_UI_USERNAME cannot contain a colon")
	}
	// Use operator configuration, never untrusted forwarded headers, to decide
	// whether cookies require HTTPS when TLS terminates at upstream nginx.
	secure := strings.HasPrefix(strings.ToLower(envStr("LUMINATE_DASHBOARD_PUBLIC_URL", "")), "https://")
	if raw := strings.TrimSpace(os.Getenv("LUMINATE_UI_COOKIE_SECURE")); raw != "" {
		secure, err = strconv.ParseBool(raw)
		if err != nil {
			return Options{}, errors.New("LUMINATE_UI_COOKIE_SECURE must be true or false")
		}
	}
	providers, err := identityProvidersFromEnv(secure)
	if err != nil {
		return Options{}, err
	}
	return Options{
		providers:       providers,
		Addr:            addr,
		Username:        user,
		Password:        pass,
		CookieSecure:    secure,
		Stores:          refs,
		ReadTimeout:     15 * time.Second,
		ShutdownTimeout: 20 * time.Second,
	}, nil
}

func ListenAndServe(opts Options) error {
	if opts.Username == "" || opts.Password == "" {
		return errors.New("dashboard username and password are required")
	}
	if len(opts.Stores) == 0 {
		return errors.New("at least one UI store is required")
	}
	if opts.Tokens != nil {
		if err := opts.Tokens.Restrict(opts.tokenOwners()); err != nil {
			return fmt.Errorf("load gateway tokens: %w", err)
		}
	}
	srv := newServer(opts)

	httpSrv := &http.Server{
		Addr:              opts.Addr,
		Handler:           srv.handler(),
		ReadHeaderTimeout: opts.ReadTimeout,
		ReadTimeout:       opts.ReadTimeout,
		WriteTimeout:      opts.ReadTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.ListenAndServe()
	}()

	slog.Info("Luminate dashboard listening",
		"addr", opts.Addr,
		"stores", len(opts.Stores),
		"auth", opts.Username != "",
	)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		slog.Info("Luminate dashboard shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), opts.ShutdownTimeout)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	}
}

type server struct {
	snapshots      snapshotCache
	opts           Options
	tpl            *template.Template
	csrfKey        string
	ruleMu         sync.Mutex
	findingMu      sync.Mutex
	authMu         sync.Mutex
	sessions       map[string]loginSession
	pending        map[string]pendingLogin
	identityClient *http.Client
	attempts       float64
	refilled       time.Time
}

func newServer(opts Options) *server {
	return &server{
		opts: opts,
		tpl: template.Must(template.New("dashboard").Funcs(template.FuncMap{
			"assetVersion": func() string { return dashboardScriptVersion },
		}).Parse(pageTemplates + loginTemplate)),
		csrfKey:  newToken() + newToken(),
		sessions: make(map[string]loginSession),
		pending:  make(map[string]pendingLogin),
		identityClient: &http.Client{
			Timeout:       6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		attempts: loginBurst,
		refilled: time.Now(),
	}
}
