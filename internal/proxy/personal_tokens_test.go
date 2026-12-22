package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"luminate/internal/engine"
	"luminate/internal/store"
)

func TestPersonalGatewayAuthentication(t *testing.T) {
	tokens := store.NewGatewayTokens(t.TempDir())
	secret, err := tokens.Issue("google:42", "client")
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{AuthToken: "shared-test", Tokens: tokens, Routes: []ProviderRoute{{Name: "primary"}, {Name: "other"}}, DefaultProvider: "other", UnauthenticatedProviders: map[string]bool{"other": true}}
	for _, tc := range []struct {
		path, secret string
		strict       bool
		want         string
	}{
		{"/primary", secret, false, "google:42"},
		{"/other", secret, false, "google:42"},
		{"/v1/models", secret, false, "google:42"},
		{"/primary", opts.AuthToken, false, "shared"},
		{"/other", "", false, "anonymous"},
		{"/other", "invalid", false, ""},
		{"/primary", "", false, ""},
		{"/primary", secret, true, "google:42"},
		{"/other", "", true, ""},
		{"/other", opts.AuthToken, true, ""},
		{"/primary", opts.AuthToken, true, ""},
	} {
		opts.RequireUserToken = tc.strict
		var actor store.Attribution
		handler := authForOptionsMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor = r.Context().Value(gatewayActorKey{}).(store.Attribution)
			w.WriteHeader(http.StatusNoContent)
		}), opts)
		req := httptest.NewRequest("GET", tc.path, nil)
		if tc.secret != "" {
			req.Header.Set("Proxy-Authorization", "Bearer "+tc.secret)
		}
		req.Header.Set("X-Luminate-User", "fake")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		want := http.StatusNoContent
		if tc.want == "" {
			want = http.StatusProxyAuthRequired
		}
		if actor.GatewayUser != tc.want || rec.Code != want {
			t.Fatalf("path %s strict=%v status=%d actor=%q, want %d %q", tc.path, tc.strict, rec.Code, actor.GatewayUser, want, tc.want)
		}
	}
}

func TestPersonalTokenTraffic(t *testing.T) {
	for _, mode := range []string{"buffer", "tee", "block"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			writer := store.NewGatewayTokens(dir)
			secret, err := writer.Issue("github:42", "laptop")
			if err != nil {
				t.Fatal(err)
			}
			actor, ok := writer.Authenticate(secret)
			if !ok {
				t.Fatal("missing token")
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "block" {
					t.Error("blocked request reached provider")
				}
				if r.Header.Get("Authorization") != "Bearer upstream" || r.Header.Get("Proxy-Authorization") != "" || strings.Contains(fmt.Sprint(r.Header), secret) {
					t.Error("wrong credentials at provider")
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"id":"resp_one","answer":"samplehit"}`)
			}))
			defer upstream.Close()
			st, err := store.New(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			action := "log"
			if mode == "block" {
				action = "block"
			}
			if err := st.SeedBuiltinRules([]store.Rule{{Name: "sample", Pattern: "samplehit", Severity: "high", Action: action}}); err != nil {
				t.Fatal(err)
			}
			px, err := New(engine.New(st), nil, Config{ProviderName: "demo", UpstreamBaseURL: upstream.URL, Enforce: mode != "tee", StreamMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			handler := authForOptionsMW(px, Options{Tokens: store.NewGatewayTokens(dir), RequireUserToken: true})
			send := func(providerAuth string) int {
				req := httptest.NewRequest("POST", "/v1/responses", strings.NewReader(`{"input":"samplehit","gateway_user":"fake"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Luminate-Session-ID", "test-session")
				req.Header.Set("Authorization", "Bearer "+providerAuth)
				req.Header.Set("Proxy-Authorization", "Bearer "+secret)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Code
			}
			if send(secret) != 400 {
				t.Fatal("misplaced personal token accepted as provider key")
			}
			wantStatus, wantCount := 200, 2
			if mode == "block" {
				wantStatus, wantCount = 403, 1
			}
			if got := send("upstream"); got != wantStatus {
				t.Fatalf("got %d want %d", got, wantStatus)
			}
			findings, requests, err := store.LoadTraffic(dir)
			if err != nil || len(requests) != wantCount || len(findings) != wantCount {
				t.Fatalf("requests=%d findings=%d err=%v", len(requests), len(findings), err)
			}
			for _, r := range requests {
				if r.Attribution != actor || r.SessionID != "test-session" {
					t.Errorf("request attribution lost: %+v", r.Attribution)
				}
			}
			for _, f := range findings {
				if f.Attribution != actor {
					t.Errorf("finding attribution lost: %+v", f.Attribution)
				}
			}
			raw, err := os.ReadFile(filepath.Join(dir, "traffic.jsonl"))
			if err != nil || bytes.Contains(raw, []byte(secret)) {
				t.Fatal("check traffic journal for secret leakage")
			}
			if mode != "block" {
				other := inspectionContext{attribution: store.Attribution{GatewayUser: "google:42", TokenID: "another-token"}}
				if got := px.sessionForResponse(other.responseKey("resp_one")); got != "" {
					t.Error("response chain crossed account boundary")
				}
			}
			if err := writer.Revoke(actor.GatewayUser, actor.TokenID); err != nil {
				t.Fatal(err)
			}
			if send("upstream") != 407 {
				t.Fatal("revoked token still worked")
			}
		})
	}
}
