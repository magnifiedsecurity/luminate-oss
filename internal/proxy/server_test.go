package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOptionsFromEnvDefaultsToMaskedStorage(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_REDACT_STORAGE", "")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if opts.RedactMode != "mask" {
		t.Fatalf("RedactMode = %q, want mask", opts.RedactMode)
	}
}

func TestOptionsFromEnvAcceptsHashStorage(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_REDACT_STORAGE", "hash")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if opts.RedactMode != "hash" {
		t.Fatalf("RedactMode = %q, want hash", opts.RedactMode)
	}
}

func TestOptionsFromEnvReadsTrafficRedaction(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_REDACT_TRAFFIC", "all")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if opts.RedactTraffic != "all" {
		t.Fatalf("RedactTraffic = %q, want all", opts.RedactTraffic)
	}
}

func TestOptionsFromEnvReadsProviderRoutes(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com,ollama=http://host.docker.internal:11434")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if len(opts.Routes) != 2 {
		t.Fatalf("len(Routes) = %d, want 2", len(opts.Routes))
	}
	if opts.Routes[0].Name != "openai" || opts.Routes[0].UpstreamBaseURL != "https://api.openai.com" {
		t.Fatalf("first route = %+v, want openai", opts.Routes[0])
	}
	if opts.Routes[1].Name != "ollama" || opts.Routes[1].UpstreamBaseURL != "http://host.docker.internal:11434" {
		t.Fatalf("second route = %+v, want ollama", opts.Routes[1])
	}
}

func TestOptionsFromEnvReadsUnauthenticatedProviders(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com,lmstudio=http://host.docker.internal:1234")
	t.Setenv("LUMINATE_UNAUTHENTICATED_PROVIDERS", "lmstudio")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if !opts.UnauthenticatedProviders["lmstudio"] {
		t.Fatalf("UnauthenticatedProviders = %+v, want lmstudio", opts.UnauthenticatedProviders)
	}
	if opts.UnauthenticatedProviders["openai"] {
		t.Fatalf("UnauthenticatedProviders = %+v, did not want openai", opts.UnauthenticatedProviders)
	}
}

func TestOptionsFromEnvReadsDefaultProvider(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com,lmstudio=http://host.docker.internal:1234")
	t.Setenv("LUMINATE_DEFAULT_PROVIDER", "lmstudio")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if opts.DefaultProvider != "lmstudio" {
		t.Fatalf("DefaultProvider = %q, want lmstudio", opts.DefaultProvider)
	}
}

func TestOptionsFromEnvRejectsUnknownDefaultProvider(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_DEFAULT_PROVIDER", "lmstudio")

	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Fatalf("OptionsFromEnv() error = %v, want unknown provider validation error", err)
	}
}

func TestOptionsFromEnvRejectsUnknownUnauthenticatedProvider(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_UNAUTHENTICATED_PROVIDERS", "lmstudio")

	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Fatalf("OptionsFromEnv() error = %v, want unknown provider validation error", err)
	}
}

func TestOptionsFromEnvRejectsInvalidProviderRoutes(t *testing.T) {
	tests := []string{
		"openai",
		"openai=https://api.openai.com,openai=https://example.com",
		"all=https://api.openai.com",
		"bad/name=https://api.openai.com",
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("LUMINATE_PROVIDER_ROUTES", raw)
			if _, err := OptionsFromEnv(); err == nil {
				t.Fatal("OptionsFromEnv() error = nil, want validation error")
			}
		})
	}
}

func TestProviderAuthMWBypassesOnlyConfiguredProvider(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authForOptionsMW(next, Options{
		AuthToken: "secret",
		Routes: []ProviderRoute{
			{Name: "openai", UpstreamBaseURL: "https://api.openai.com"},
			{Name: "lmstudio", UpstreamBaseURL: "http://host.docker.internal:1234"},
		},
		UnauthenticatedProviders: map[string]bool{"lmstudio": true},
	})

	req := httptest.NewRequest(http.MethodPost, "/lmstudio/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("lmstudio status = %d, want 204", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/openai/v1/responses", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("openai status = %d, want 407", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/openai/v1/responses", nil)
	req.Header.Set("Proxy-Authorization", "Bearer secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("openai authenticated status = %d, want 204", rec.Code)
	}
	if called != 2 {
		t.Fatalf("called = %d, want 2", called)
	}
}

func TestSummaryPathUsesGatewayRouting(t *testing.T) {
	const path = "/api/summary"
	for _, tc := range []struct {
		name, fallback string
		exempt, token  bool
		want           int
	}{
		{"no default", "", false, true, http.StatusNotFound},
		{"protected default", "local", false, false, http.StatusProxyAuthRequired},
		{"authenticated default", "local", false, true, http.StatusNoContent},
		{"exempt default", "local", true, false, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path {
					t.Errorf("default provider received path %q", r.URL.Path)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			gateway, err := NewProviderGatewayWithDefault(map[string]http.Handler{"local": stub}, tc.fallback)
			if err != nil {
				t.Fatal(err)
			}
			opts := Options{
				AuthToken:       "example",
				Routes:          []ProviderRoute{{Name: "local"}},
				DefaultProvider: tc.fallback,
			}
			if tc.exempt {
				opts.UnauthenticatedProviders = map[string]bool{"local": true}
			}
			handler := authForOptionsMW(gateway, opts)
			req := httptest.NewRequest(http.MethodGet, path, nil)
			if tc.token {
				req.Header.Set("Proxy-Authorization", "Bearer example")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("GET %s returned %d, want %d", path, rec.Code, tc.want)
			}
		})
	}
}

func TestProviderAuthMWBypassesDefaultUnauthenticatedProvider(t *testing.T) {
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})
	handler := authForOptionsMW(next, Options{
		AuthToken: "secret",
		Routes: []ProviderRoute{
			{Name: "openai", UpstreamBaseURL: "https://api.openai.com"},
			{Name: "lmstudio", UpstreamBaseURL: "http://host.docker.internal:1234"},
		},
		DefaultProvider:          "lmstudio",
		UnauthenticatedProviders: map[string]bool{"lmstudio": true},
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("default lmstudio status = %d, want 204", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/openai/v1/responses", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("openai status = %d, want 407", rec.Code)
	}
	if called != 1 {
		t.Fatalf("called = %d, want 1", called)
	}
}

func TestListenAndServeRejectsUnauthenticatedNonLoopbackByDefault(t *testing.T) {
	err := ListenAndServeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), Options{Addr: "0.0.0.0:0"})
	if err == nil || !strings.Contains(err.Error(), "without LUMINATE_AUTH_TOKEN") {
		t.Fatalf("ListenAndServe() error = %v, want unauthenticated bind error", err)
	}
}

func TestOptionsFromEnvForcesBufferForTrafficRedaction(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_MODE", "observe")
	t.Setenv("LUMINATE_REDACT_TRAFFIC", "rule")
	t.Setenv("LUMINATE_STREAM_MODE", "tee")

	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatalf("OptionsFromEnv() error = %v", err)
	}
	if opts.StreamMode != "buffer" {
		t.Fatalf("StreamMode = %q, want buffer", opts.StreamMode)
	}
}

func TestOptionsFromEnvRejectsInvalidNumericConfig(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "openai=https://api.openai.com")
	t.Setenv("LUMINATE_MAX_BODY", "not-a-number")

	if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), "LUMINATE_MAX_BODY") {
		t.Fatalf("OptionsFromEnv() error = %v, want max body validation error", err)
	}
}

func TestRateLimitRejectsNonFiniteValues(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "local=http://localhost:11434")
	for _, key := range []string{"LUMINATE_RATE_RPS", "LUMINATE_RATE_BURST"} {
		t.Run(key, func(t *testing.T) {
			for _, value := range []string{"NaN", "+Inf"} {
				t.Setenv(key, value)
				if _, err := OptionsFromEnv(); err == nil || !strings.Contains(err.Error(), key) {
					t.Errorf("accepted %s=%s or returned wrong error: %v", key, value, err)
				}
			}
		})
	}
}

func TestClientIPUsesNearestUntrustedHopAcrossHeaderLines(t *testing.T) {
	trusted, err := parseCIDRs("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:443"
	req.Header.Add("X-Forwarded-For", "198.51.100.1")
	req.Header.Add("X-Forwarded-For", "203.0.113.5, 10.0.0.2")
	if got := clientIP(req, trusted); got != "203.0.113.5" {
		t.Errorf("unexpected rate limit key %q", got)
	}
	req.Header.Add("X-Forwarded-For", "invalid")
	if got := clientIP(req, trusted); got != "10.0.0.1" {
		t.Errorf("malformed chain should fall back to peer, got %q", got)
	}
}

func TestProxyRejectsExampleToken(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "local=http://localhost:11434")
	for _, token := range []string{"   ", "replace-with-a-long-random-token"} {
		t.Setenv("LUMINATE_AUTH_TOKEN", token)
		if _, err := OptionsFromEnv(); err == nil {
			t.Error("accepted placeholder gateway token")
		}
	}
}
