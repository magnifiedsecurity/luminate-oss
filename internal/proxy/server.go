package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"luminate/internal/store"
)

// ProviderRoute maps a server-controlled gateway path prefix to one upstream.
type ProviderRoute struct {
	Name            string
	UpstreamBaseURL string
}

// Options is the full runtime configuration for the listening proxy server,
// assembled from environment variables via OptionsFromEnv.
type Options struct {
	// Listening surface
	Addr             string
	AuthToken        string
	Tokens           *store.GatewayTokens
	RequireUserToken bool
	TrustedProxies   []*net.IPNet
	TLSCert          string
	TLSKey           string
	RateRPS          float64
	RateBurst        float64

	// Proxy core
	Routes                   []ProviderRoute
	DefaultProvider          string
	UnauthenticatedProviders map[string]bool
	MaxBody                  int64
	MaxInspectBytes          int
	StreamMode               string
	UpstreamTimeout          time.Duration
	Enforce                  bool

	// Storage: "mask" (default), "hash", or "none"
	RedactMode string
	// Traffic: "none" (default), "rule", or "all"
	RedactTraffic string

	// Server timeouts
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
}

// OptionsFromEnv reads and validates proxy configuration from LUMINATE_* env vars.
func OptionsFromEnv() (Options, error) {
	requireUserToken, err := strconv.ParseBool(envStr("LUMINATE_REQUIRE_USER_TOKEN", "false"))
	if err != nil {
		return Options{}, errors.New("LUMINATE_REQUIRE_USER_TOKEN must be true or false")
	}
	token := os.Getenv("LUMINATE_AUTH_TOKEN")
	if strings.HasPrefix(token, store.GatewayTokenPrefix) {
		return Options{}, errors.New("a personal gateway token belongs in the client, not the server LUMINATE_AUTH_TOKEN")
	}
	if token != "" && (strings.TrimSpace(token) == "" || token == "replace-with-a-long-random-token") {
		return Options{}, errors.New("LUMINATE_AUTH_TOKEN must not be whitespace or an example token")
	}
	routes, err := routesFromEnv()
	if err != nil {
		return Options{}, err
	}
	defaultProvider, err := parseDefaultProvider(os.Getenv("LUMINATE_DEFAULT_PROVIDER"), routes)
	if err != nil {
		return Options{}, err
	}
	unauthenticatedProviders, err := parseUnauthenticatedProviders(os.Getenv("LUMINATE_UNAUTHENTICATED_PROVIDERS"), routes)
	if err != nil {
		return Options{}, err
	}

	trusted, err := parseCIDRs(os.Getenv("LUMINATE_TRUSTED_PROXIES"))
	if err != nil {
		return Options{}, fmt.Errorf("LUMINATE_TRUSTED_PROXIES: %w", err)
	}

	streamMode := strings.ToLower(strings.TrimSpace(os.Getenv("LUMINATE_STREAM_MODE")))
	if streamMode == "" {
		streamMode = "buffer"
	}
	if streamMode != "tee" && streamMode != "buffer" {
		return Options{}, fmt.Errorf("LUMINATE_STREAM_MODE must be tee or buffer, got %q", streamMode)
	}

	mode := strings.ToLower(strings.TrimSpace(os.Getenv("LUMINATE_MODE")))
	if mode == "" {
		mode = "enforce"
	}
	if mode != "observe" && mode != "enforce" {
		return Options{}, fmt.Errorf("LUMINATE_MODE must be observe or enforce, got %q", mode)
	}

	cert := os.Getenv("LUMINATE_TLS_CERT")
	key := os.Getenv("LUMINATE_TLS_KEY")
	if (cert == "") != (key == "") {
		return Options{}, errors.New("LUMINATE_TLS_CERT and LUMINATE_TLS_KEY must be set together")
	}

	redact := strings.ToLower(strings.TrimSpace(os.Getenv("LUMINATE_REDACT_STORAGE")))
	switch redact {
	case "none":
		redact = "none"
	case "hash":
		redact = "hash"
	case "", "mask":
		redact = "mask"
	default:
		return Options{}, fmt.Errorf("LUMINATE_REDACT_STORAGE must be hash, mask, or none, got %q", redact)
	}

	trafficRedact := strings.ToLower(strings.TrimSpace(os.Getenv("LUMINATE_REDACT_TRAFFIC")))
	switch trafficRedact {
	case "", "none":
		trafficRedact = "none"
	case "all":
		trafficRedact = "all"
	case "rule":
		trafficRedact = "rule"
	default:
		return Options{}, fmt.Errorf("LUMINATE_REDACT_TRAFFIC must be none, rule, or all, got %q", trafficRedact)
	}

	rateRPS, err := positiveFloatEnv("LUMINATE_RATE_RPS", 50)
	if err != nil {
		return Options{}, err
	}
	rateBurst, err := positiveFloatEnv("LUMINATE_RATE_BURST", 100)
	if err != nil {
		return Options{}, err
	}
	maxBody, err := positiveInt64Env("LUMINATE_MAX_BODY", 10*1024*1024)
	if err != nil {
		return Options{}, err
	}
	maxInspect, err := positiveInt64Env("LUMINATE_MAX_RESP_INSPECT", 1024*1024)
	if err != nil {
		return Options{}, err
	}
	upstreamTimeout, err := positiveInt64Env("LUMINATE_UPSTREAM_TIMEOUT", 120)
	if err != nil {
		return Options{}, err
	}
	readTimeout, err := positiveInt64Env("LUMINATE_READ_TIMEOUT", 120)
	if err != nil {
		return Options{}, err
	}

	// Blocking and redaction decisions must be made before response bytes leave
	// the gateway, so these modes always buffer responses.
	if mode == "enforce" || trafficRedact != "none" {
		streamMode = "buffer"
	}

	return Options{
		Addr:                     envStr("LUMINATE_ADDR", "127.0.0.1:7080"),
		AuthToken:                token,
		RequireUserToken:         requireUserToken,
		TrustedProxies:           trusted,
		TLSCert:                  cert,
		TLSKey:                   key,
		RateRPS:                  rateRPS,
		RateBurst:                rateBurst,
		Routes:                   routes,
		DefaultProvider:          defaultProvider,
		UnauthenticatedProviders: unauthenticatedProviders,
		MaxBody:                  maxBody,
		MaxInspectBytes:          int(maxInspect),
		StreamMode:               streamMode,
		UpstreamTimeout:          time.Duration(upstreamTimeout) * time.Second,
		Enforce:                  mode == "enforce",
		RedactMode:               redact,
		RedactTraffic:            trafficRedact,
		ReadHeaderTimeout:        15 * time.Second,
		ReadTimeout:              time.Duration(readTimeout) * time.Second,
		IdleTimeout:              120 * time.Second,
		ShutdownTimeout:          20 * time.Second,
	}, nil
}

// ListenAndServeHandler starts the authenticated listening gateway around an
// already-constructed proxy handler.
func ListenAndServeHandler(proxied http.Handler, opts Options) error {
	if proxied == nil {
		return errors.New("proxy handler is required")
	}
	host, _, err := net.SplitHostPort(opts.Addr)
	if err != nil {
		return fmt.Errorf("invalid LUMINATE_ADDR %q: %w", opts.Addr, err)
	}
	loopback := isLoopbackHost(host)
	tlsEnabled := opts.TLSCert != "" && opts.TLSKey != ""

	// Bind-safety gate (fail closed): never expose a non-loopback interface
	// without an auth token.
	if !loopback && opts.AuthToken == "" && !opts.RequireUserToken {
		return fmt.Errorf("[security] refusing to bind non-loopback address %q without LUMINATE_AUTH_TOKEN", opts.Addr)
	}

	// Inner chain: auth → rate-limit → proxy. Applied to all proxied traffic.
	rl := newRateLimiter(opts.RateRPS, opts.RateBurst)
	defer rl.close()
	proxied = rateLimitMW(proxied, rl, opts.TrustedProxies)
	proxied = authForOptionsMW(proxied, opts)

	// /healthz is intentionally outside auth + rate limiting.
	root := http.NewServeMux()
	root.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	root.Handle("/", proxied)

	handler := recoverMW(securityHeadersMW(root, tlsEnabled))

	srv := &http.Server{
		Addr:              opts.Addr,
		Handler:           handler,
		ReadHeaderTimeout: opts.ReadHeaderTimeout,
		ReadTimeout:       opts.ReadTimeout,
		IdleTimeout:       opts.IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		// WriteTimeout is deliberately 0: streamed LLM responses are long-lived.
		// Time-to-first-byte is bounded by the upstream Transport's
		// ResponseHeaderTimeout instead.
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if tlsEnabled {
			errCh <- srv.ListenAndServeTLS(opts.TLSCert, opts.TLSKey)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	mode := "observe"
	if opts.Enforce {
		mode = "enforce"
	}
	logArgs := []any{
		"addr", opts.Addr,
		"mode", mode,
		"tls", tlsEnabled,
		"auth", opts.AuthToken != "" || opts.RequireUserToken,
		"require_user_token", opts.RequireUserToken,
		"stream_mode", opts.StreamMode,
		"redact_storage", opts.RedactMode,
		"redact_traffic", opts.RedactTraffic,
	}
	logArgs = append(logArgs, "providers", providerNames(opts.Routes))
	if opts.DefaultProvider != "" {
		logArgs = append(logArgs, "default_provider", opts.DefaultProvider)
	}
	if !opts.RequireUserToken && len(opts.UnauthenticatedProviders) > 0 {
		logArgs = append(logArgs, "unauthenticated_providers", providerSetNames(opts.UnauthenticatedProviders))
	}
	slog.Info("Luminate proxy listening", logArgs...)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		slog.Info("Luminate proxy shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), opts.ShutdownTimeout)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

// ---- middleware -------------------------------------------------------------

type gatewayActorKey struct{}

// Proxy-Authorization is exclusively for gateway authentication. Authorization
// and x-api-key remain reserved for the upstream provider.
func authForOptionsMW(next http.Handler, opts Options) http.Handler {
	expected := []byte("Bearer " + opts.AuthToken)
	routeNames := providerNameMap(opts.Routes)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Avoid forwarding a personal credential accidentally used as a provider key or session ID.
		for _, header := range []string{"Authorization", "X-Api-Key", "X-Luminate-Session-ID"} {
			for _, value := range r.Header.Values(header) {
				if strings.Contains(value, store.GatewayTokenPrefix) {
					writeError(w, http.StatusBadRequest, "send gateway credentials in Proxy-Authorization")
					return
				}
			}
		}
		values := r.Header.Values("Proxy-Authorization")
		var actor store.Attribution
		if len(values) == 1 {
			header := values[0]
			if !opts.RequireUserToken && opts.AuthToken != "" && subtle.ConstantTimeCompare([]byte(header), expected) == 1 {
				actor.GatewayUser = "shared"
			} else if secret, ok := strings.CutPrefix(header, "Bearer "); ok {
				actor, _ = opts.Tokens.Authenticate(secret)
			}
		} else if len(values) == 0 && !opts.RequireUserToken {
			// A supplied invalid or revoked credential never silently becomes anonymous.
			if opts.AuthToken == "" || opts.UnauthenticatedProviders[authProviderForPath(r.URL.Path, routeNames, opts.DefaultProvider)] {
				actor.GatewayUser = "anonymous"
			}
		}
		if actor.GatewayUser == "" {
			w.Header().Set("Proxy-Authenticate", "Bearer")
			writeError(w, http.StatusProxyAuthRequired, "proxy authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), gatewayActorKey{}, actor)))
	})
}

func authProviderForPath(path string, routes map[string]bool, defaultProvider string) string {
	provider, _, ok := splitProviderPath(path)
	if ok && routes[provider] {
		return provider
	}
	return defaultProvider
}

func securityHeadersMW(next http.Handler, tlsEnabled bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if tlsEnabled {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func recoverMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				id := trackingID()
				slog.Error("[security] proxy panic recovered",
					"tracking_id", id, "path", sanitizePath(r.URL.Path), "panic", rec)
				writeError(w, http.StatusInternalServerError, "internal error (tracking id "+id+")")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func rateLimitMW(next http.Handler, rl *rateLimiter, trusted []*net.IPNet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rl.allow(clientIP(r, trusted)) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- rate limiter -----------------------------------------------------------

// rateLimiter is a per-client token-bucket limiter with a bounded map and
// TTL-based eviction (so the map can never grow without limit).
type rateLimiter struct {
	mu         sync.Mutex
	buckets    map[string]*tokenBucket
	rps        float64
	burst      float64
	maxEntries int
	ttl        time.Duration
	stop       chan struct{}
	stopOnce   sync.Once
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(rps, burst float64) *rateLimiter {
	if rps <= 0 {
		rps = 50
	}
	if burst < 1 {
		burst = rps
	}
	rl := &rateLimiter{
		buckets:    make(map[string]*tokenBucket),
		rps:        rps,
		burst:      burst,
		maxEntries: 10000,
		ttl:        10 * time.Minute,
		stop:       make(chan struct{}),
	}
	go rl.sweep()
	return rl
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	b, ok := rl.buckets[key]
	if !ok {
		// Bounded growth: refuse new clients when the table is full (fail closed).
		if len(rl.buckets) >= rl.maxEntries {
			slog.Warn("[security] rate limiter table full, refusing new client", "client", key)
			return false
		}
		rl.buckets[key] = &tokenBucket{tokens: rl.burst - 1, last: now}
		return true
	}
	b.tokens += now.Sub(b.last).Seconds() * rl.rps
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (rl *rateLimiter) sweep() {
	t := time.NewTicker(rl.ttl)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			rl.mu.Lock()
			now := time.Now()
			for k, b := range rl.buckets {
				if now.Sub(b.last) > rl.ttl {
					delete(rl.buckets, k)
				}
			}
			rl.mu.Unlock()
		case <-rl.stop:
			return
		}
	}
}

func (rl *rateLimiter) close() {
	rl.stopOnce.Do(func() { close(rl.stop) })
}

// clientIP returns the request's client IP. X-Forwarded-For is honored only when
// the immediate peer is within the trusted-proxy allowlist (anti-spoofing).
func clientIP(r *http.Request, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer != nil && ipInAny(peer, trusted) {
		// A trusted proxy can append a separate field line. Walk the entire
		// list from the nearest hop, including repeated header fields.
		fields := r.Header.Values("X-Forwarded-For")
		for i := len(fields) - 1; i >= 0; i-- {
			chain := strings.Split(fields[i], ",")
			for index := len(chain) - 1; index >= 0; index-- {
				address := net.ParseIP(strings.TrimSpace(chain[index]))
				if address == nil {
					return host
				}
				if !ipInAny(address, trusted) {
					return address.String()
				}
			}
		}
	}
	return host
}

// ---- env + small helpers ----------------------------------------------------

func parseCIDRs(s string) ([]*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", part, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func routesFromEnv() ([]ProviderRoute, error) {
	raw := strings.TrimSpace(os.Getenv("LUMINATE_PROVIDER_ROUTES"))
	if raw == "" {
		return nil, errors.New("LUMINATE_PROVIDER_ROUTES is required in proxy mode")
	}
	return parseProviderRoutes(raw)
}

func parseProviderRoutes(raw string) ([]ProviderRoute, error) {
	var routes []ProviderRoute
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		pieces := strings.SplitN(part, "=", 2)
		if len(pieces) != 2 {
			return nil, errors.New("provider route must be provider=url")
		}
		name, err := normalizeProviderName(pieces[0])
		if err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate provider route %q", name)
		}
		upstream := strings.TrimSpace(pieces[1])
		if upstream == "" {
			return nil, fmt.Errorf("provider route %q has an empty upstream URL", name)
		}
		seen[name] = true
		routes = append(routes, ProviderRoute{Name: name, UpstreamBaseURL: upstream})
	}
	if len(routes) == 0 {
		return nil, errors.New("LUMINATE_PROVIDER_ROUTES did not contain any routes")
	}
	return routes, nil
}

func parseDefaultProvider(raw string, routes []ProviderRoute) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	name, err := normalizeProviderName(raw)
	if err != nil {
		return "", fmt.Errorf("LUMINATE_DEFAULT_PROVIDER: %w", err)
	}
	if !providerNameMap(routes)[name] {
		return "", fmt.Errorf("LUMINATE_DEFAULT_PROVIDER contains unknown provider %q", name)
	}
	return name, nil
}

func parseUnauthenticatedProviders(raw string, routes []ProviderRoute) (map[string]bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}

	routeNames := providerNameMap(routes)
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		name, err := normalizeProviderName(part)
		if err != nil {
			return nil, fmt.Errorf("LUMINATE_UNAUTHENTICATED_PROVIDERS: %w", err)
		}
		if !routeNames[name] {
			return nil, fmt.Errorf("LUMINATE_UNAUTHENTICATED_PROVIDERS contains unknown provider %q", name)
		}
		out[name] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func providerNameMap(routes []ProviderRoute) map[string]bool {
	routeNames := make(map[string]bool, len(routes))
	for _, route := range routes {
		routeNames[route.Name] = true
	}
	return routeNames
}

func normalizeProviderName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" {
		return "", errors.New("provider name is required")
	}
	if len(name) > 64 {
		return "", fmt.Errorf("provider name %q is too long", name)
	}
	switch name {
	case "all", "healthz":
		return "", fmt.Errorf("provider name %q is reserved", name)
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return "", fmt.Errorf("provider name %q may contain only letters, digits, hyphen, and underscore", name)
	}
	return name, nil
}

func providerNames(routes []ProviderRoute) string {
	names := make([]string, 0, len(routes))
	for _, route := range routes {
		names = append(names, route.Name)
	}
	return strings.Join(names, ",")
}

func providerSetNames(providers map[string]bool) string {
	names := make([]string, 0, len(providers))
	for provider := range providers {
		names = append(names, provider)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func ipInAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func trackingID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b)
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func positiveInt64Env(key string, def int64) (int64, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer, got %q", key, value)
	}
	return n, nil
}

func positiveFloatEnv(key string, def float64) (float64, error) {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return def, nil
	}
	n, err := strconv.ParseFloat(value, 64)
	if err != nil || n <= 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("%s must be a positive number, got %q", key, value)
	}
	return n, nil
}
