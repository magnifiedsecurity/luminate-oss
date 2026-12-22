package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProviderGatewayRoutesAndStripsPrefix(t *testing.T) {
	var gotPath, gotQuery string
	gw, err := NewProviderGateway(map[string]http.Handler{
		"openai": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusNoContent)
		}),
	})
	if err != nil {
		t.Fatalf("NewProviderGateway() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/openai/v1/responses?trace=1", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if gotPath != "/v1/responses" {
		t.Fatalf("path = %q, want /v1/responses", gotPath)
	}
	if gotQuery != "trace=1" {
		t.Fatalf("query = %q, want trace=1", gotQuery)
	}
}

func TestProviderGatewayRejectsMissingAndUnknownProvider(t *testing.T) {
	gw, err := NewProviderGateway(map[string]http.Handler{
		"openai": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	})
	if err != nil {
		t.Fatalf("NewProviderGateway() error = %v", err)
	}
	for _, path := range []string{"/", "/anthropic/v1/messages"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", path, rec.Code)
		}
	}
}

func TestProviderGatewayDefaultProviderKeepsRootPath(t *testing.T) {
	var gotPath string
	gw, err := NewProviderGatewayWithDefault(map[string]http.Handler{
		"lmstudio": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		}),
	}, "lmstudio")
	if err != nil {
		t.Fatalf("NewProviderGatewayWithDefault() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q, want /v1/chat/completions", gotPath)
	}
}

func TestProviderGatewayRejectsUnknownDefaultProvider(t *testing.T) {
	_, err := NewProviderGatewayWithDefault(map[string]http.Handler{
		"openai": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	}, "lmstudio")
	if err == nil {
		t.Fatal("NewProviderGatewayWithDefault() error = nil, want validation error")
	}
}
