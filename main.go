package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"luminate/internal/dashboard"
	"luminate/internal/engine"
	"luminate/internal/metrics"
	"luminate/internal/proxy"
	"luminate/internal/rules"
	"luminate/internal/store"
)

var (
	version = "dev"
	commit  = "unknown"
)

// healthcheck performs an HTTP GET against the local /healthz endpoint and
// returns a process exit code. It is used by the container HEALTHCHECK.
func healthcheck() int {
	addr := os.Getenv("LUMINATE_ADDR")
	if os.Getenv("LUMINATE_TRANSPORT") == "ui" {
		addr = os.Getenv("LUMINATE_UI_ADDR")
	}
	if addr == "" {
		if os.Getenv("LUMINATE_TRANSPORT") == "ui" {
			addr = "127.0.0.1:9090"
		} else {
			addr = "127.0.0.1:7080"
		}
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		port = "7080"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func storePath() (string, error) {
	if p := os.Getenv("LUMINATE_DB"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".luminate-oss"), nil
}

func providerStorePath(root, provider string) string {
	return filepath.Join(root, provider)
}

func cleanTrafficStores() error {
	root, err := storePath()
	if err != nil {
		return err
	}
	opts, err := proxy.OptionsFromEnv()
	if err != nil {
		return store.ClearTrafficFiles(root)
	}
	for _, route := range opts.Routes {
		if err := store.ClearTrafficFiles(providerStorePath(root, route.Name)); err != nil {
			return err
		}
	}
	return nil
}

func configureEngine(eng *engine.Engine, opts proxy.Options) {
	eng.SetProfile(os.Getenv("LUMINATE_RULE_PROFILE"))
	switch opts.RedactMode {
	case "none":
		eng.SetRedactMode(engine.RedactNone)
	case "mask":
		eng.SetRedactMode(engine.RedactMask)
	default:
		eng.SetRedactMode(engine.RedactHash)
	}
	switch opts.RedactTraffic {
	case "all":
		eng.SetRedactTrafficMode(engine.RedactTrafficAll)
	case "rule":
		eng.SetRedactTrafficMode(engine.RedactTrafficRule)
	default:
		eng.SetRedactTrafficMode(engine.RedactTrafficNone)
	}
}

func buildProxyHandler(root string, opts proxy.Options, emitter *metrics.Emitter) (http.Handler, []*store.Store, error) {
	if len(opts.Routes) == 0 {
		return nil, nil, fmt.Errorf("at least one provider route is required")
	}

	stores := make([]*store.Store, 0, len(opts.Routes))
	handlers := make(map[string]http.Handler, len(opts.Routes))
	for _, route := range opts.Routes {
		dir := providerStorePath(root, route.Name)
		st, err := store.New(dir)
		if err != nil {
			return nil, stores, fmt.Errorf("open %s store %q: %w", route.Name, dir, err)
		}
		stores = append(stores, st)
		if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
			return nil, stores, fmt.Errorf("seed %s builtin rules: %w", route.Name, err)
		}

		eng := engine.New(st)
		configureEngine(eng, opts)
		if err := eng.Prepare(); err != nil {
			return nil, stores, fmt.Errorf("prepare %s inspection policy: %w", route.Name, err)
		}
		px, err := proxy.New(eng, emitter, proxy.Config{
			ProviderName:    route.Name,
			UpstreamBaseURL: route.UpstreamBaseURL,
			MaxBody:         opts.MaxBody,
			MaxInspectBytes: opts.MaxInspectBytes,
			StreamMode:      opts.StreamMode,
			UpstreamTimeout: opts.UpstreamTimeout,
			Enforce:         opts.Enforce,
			FailClosed:      opts.Enforce || opts.RedactTraffic != "none",
		})
		if err != nil {
			return nil, stores, fmt.Errorf("configure %s route: %w", route.Name, err)
		}
		handlers[route.Name] = px
	}

	gateway, err := proxy.NewProviderGatewayWithDefault(handlers, opts.DefaultProvider)
	if err != nil {
		return nil, stores, err
	}
	return gateway, stores, nil
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-healthcheck":
			os.Exit(healthcheck())
		case "-version", "--version":
			fmt.Printf("Luminate %s (%s)\n", version, commit)
			return
		case "-clean":
			if err := cleanTrafficStores(); err != nil {
				slog.Error("clear traffic stores", "err", err)
				os.Exit(1)
			}
			slog.Info("gateway findings and requests cleared")
			return
		}
	}

	transport := os.Getenv("LUMINATE_TRANSPORT")
	if transport == "" {
		transport = "proxy"
	}

	root, err := storePath()
	if err != nil {
		slog.Error("resolve database directory", "err", err)
		os.Exit(1)
	}
	tokens := store.NewGatewayTokens(root)
	if transport == "ui" {
		opts, err := dashboard.OptionsFromEnv()
		if err != nil {
			slog.Error("[security] dashboard config", "err", err)
			os.Exit(1)
		}
		opts.Tokens = tokens
		if err := dashboard.ListenAndServe(opts); err != nil {
			slog.Error("[security] dashboard serve", "err", err)
			os.Exit(1)
		}
		return
	}

	if transport != "proxy" {
		slog.Error("unknown LUMINATE_TRANSPORT (want proxy|ui)", "value", transport)
		os.Exit(1)
	}

	opts, err := proxy.OptionsFromEnv()
	if err != nil {
		slog.Error("[security] proxy config", "err", err)
		os.Exit(1)
	}
	opts.Tokens = tokens
	metricsConfig, err := metrics.ConfigFromEnv()
	if err != nil {
		slog.Error("[security] metrics config", "err", err)
		os.Exit(1)
	}
	emitter := metrics.New(metricsConfig)
	defer emitter.Close()

	handler, stores, err := buildProxyHandler(root, opts, emitter)
	if err != nil {
		slog.Error("[security] proxy setup", "err", err)
		os.Exit(1)
	}
	defer func() {
		for _, st := range stores {
			if err := st.Close(); err != nil {
				slog.Error("close store", "err", err)
			}
		}
	}()
	if err := proxy.ListenAndServeHandler(handler, opts); err != nil {
		slog.Error("[security] proxy serve", "err", err)
		os.Exit(1)
	}
}
