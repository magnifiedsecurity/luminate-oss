package dashboard

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"luminate/internal/store"
)

func identityEnv(t *testing.T) {
	t.Helper()
	t.Setenv("LUMINATE_UI_USERNAME", "admin")
	t.Setenv("LUMINATE_UI_PASSWORD", "password")
	t.Setenv("LUMINATE_UI_COOKIE_SECURE", "")
	t.Setenv("LUMINATE_DASHBOARD_PUBLIC_URL", "https://dashboard.example.com")
	for _, name := range []string{"GITHUB", "GOOGLE"} {
		prefix := "LUMINATE_UI_" + name
		t.Setenv(prefix+"_CLIENT_ID", "client-"+name)
		t.Setenv(prefix+"_CLIENT_SECRET", "test-only")
		t.Setenv(prefix+"_ALLOWED_IDS", "42, 123")
	}
}

func TestIdentityConfiguration(t *testing.T) {
	identityEnv(t)
	for _, tc := range []struct{ key, value string }{
		{"LUMINATE_DASHBOARD_PUBLIC_URL", ""},
		{"LUMINATE_DASHBOARD_PUBLIC_URL", "http://dashboard.example.com"},
		{"LUMINATE_DASHBOARD_PUBLIC_URL", "https://user@dashboard.example.com"},
		{"LUMINATE_DASHBOARD_PUBLIC_URL", "https://dashboard.example.com/path"},
		{"LUMINATE_UI_COOKIE_SECURE", "false"},
		{"LUMINATE_UI_GITHUB_CLIENT_ID", ""},
		{"LUMINATE_UI_GOOGLE_CLIENT_SECRET", ""},
		{"LUMINATE_UI_GITHUB_ALLOWED_IDS", "user"},
		{"LUMINATE_UI_GOOGLE_ALLOWED_IDS", "*"},
		{"LUMINATE_UI_GOOGLE_ALLOWED_IDS", "user@example.com"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := OptionsFromEnv(); err == nil {
				t.Fatal("accepted invalid provider settings")
			}
		})
	}
	t.Setenv("LUMINATE_DASHBOARD_PUBLIC_URL", "http://127.0.0.1:9090/")
	opts, err := OptionsFromEnv()
	if err != nil || len(opts.providers) != 2 || opts.providers[1].callback != "http://127.0.0.1:9090/login/google/callback" {
		t.Fatalf("loopback configuration failed: %v", err)
	}
	plain := authTestServer().handler()
	if strings.Contains(authRequest(plain, "GET", "/login", nil).Body.String(), "Continue with") {
		t.Fatal("unconfigured sign-in button")
	}
	page := authRequest(newServer(opts).handler(), "GET", "/login?next=%2Frules%3Fa%3D1%26b%3D2", nil).Body.String()
	for _, want := range []string{"Continue with Google", "Continue with GitHub", `action="/login"`, `href="/login/github?next=%2frules%3fa%3d1%26b%3d2"`} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(page, "test-only") {
		t.Fatal("login page exposed the client secret")
	}
}

func startIdentityFlow(t *testing.T, h http.Handler, p identityProvider, next string) (*http.Cookie, url.Values) {
	t.Helper()
	rec := authRequest(h, "GET", p.path()+"?next="+url.QueryEscape(next), nil)
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != 303 || !strings.HasPrefix(location.String(), p.authorizeURL+"?") {
		t.Fatalf("invalid authorization redirect: %d", rec.Code)
	}
	query := location.Query()
	if query.Get("redirect_uri") != "https://dashboard.example.com"+p.path()+"/callback" || query.Get("client_id") != p.clientID ||
		query.Get("state") == "" || query.Get("code_challenge_method") != "S256" || query.Has("client_secret") || query.Has("next") {
		t.Fatal("incorrect authorization parameters")
	}
	cookie := rec.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || !strings.HasPrefix(cookie.Name, "__Host-") {
		t.Fatal("insecure flow cookie")
	}
	return cookie, query
}

func TestIdentitySignIn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		index   int
		profile string
		want    int
	}{
		{"GitHub", 0, `{"id":42,"login":"other"}`, 303},
		{"Google", 1, `{"sub":"42","email_verified":true}`, 303},
		{"unknown GitHub account", 0, `{"id":99,"login":"42"}`, 403},
		{"empty allowlist", 1, `{"sub":"42","email_verified":true}`, 403},
		{"unverified Google account", 1, `{"sub":"42","email_verified":false}`, 502},
		{"missing subject", 1, `{"email_verified":true}`, 502},
		{"redirect", 0, "", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identityEnv(t)
			if tc.name == "empty allowlist" {
				t.Setenv("LUMINATE_UI_GOOGLE_ALLOWED_IDS", "")
			}
			opts, err := OptionsFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			opts.Tokens = store.NewGatewayTokens(t.TempDir())
			p := &opts.providers[tc.index]
			var challenge string
			stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("client_secret") != p.secret ||
						r.PostForm.Get("redirect_uri") != p.callback || r.PostForm.Get("code") != "example-code" {
						t.Error("incorrect token exchange")
					}
					hash := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
					if base64.RawURLEncoding.EncodeToString(hash[:]) != challenge {
						t.Error("invalid PKCE verifier")
					}
					if tc.name == "redirect" {
						http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
						return
					}
					fmt.Fprint(w, `{"token_type":"bearer","access_token":"temporary"}`)
				case "/user":
					if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer temporary" {
						t.Error("invalid account lookup")
					}
					fmt.Fprint(w, tc.profile)
				default:
					t.Error("followed provider redirect")
				}
			}))
			defer stub.Close()
			p.tokenURL, p.userURL = stub.URL+"/token", stub.URL+"/user"
			s := newServer(opts)
			h := s.handler()
			const next = "/findings?review=confirmed&provider=demo"
			cookie, query := startIdentityFlow(t, h, *p, next)
			challenge = query.Get("code_challenge")
			callback := p.path() + "/callback?code=example-code&state=" + query.Get("state")
			rec := authRequest(h, "GET", callback, nil, cookie)
			if rec.Code != tc.want || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("callback returned %d, want %d", rec.Code, tc.want)
			}
			if got := authRequest(h, "GET", callback, nil, cookie).Code; got != 403 {
				t.Fatalf("replayed callback = %d", got)
			}
			if tc.want != 303 {
				if len(s.sessions) != 0 {
					t.Fatal("session issued for rejected sign-in")
				}
				if tc.want == 403 && !strings.Contains(rec.Body.String(), "account ID") {
					t.Fatal("missing enrollment instructions")
				}
				if strings.Contains(rec.Body.String(), "temporary") {
					t.Fatal("token exposed")
				}
				return
			}
			if rec.Header().Get("Location") != next {
				t.Fatal("lost original local destination")
			}
			var session *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == "__Host-luminate_session" {
					session = c
				}
			}
			if session == nil {
				t.Fatal("missing session")
			}
			if authRequest(h, "GET", "/rules", nil, session).Code != http.StatusForbidden {
				t.Fatal("external account received administrator rights")
			}
			issueTokenInBrowser(t, s, session, p.Name+":42")
			page := authRequest(h, "GET", "/", nil, session)
			if page.Code != 200 || !strings.Contains(page.Body.String(), p.Name+":42") {
				t.Fatal("dashboard lost identity")
			}
			req := httptest.NewRequest("GET", "/", nil)
			req.AddCookie(session)
			req.SetBasicAuth("admin", "password")
			s.auth(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if actorFromRequest(r) != p.Name+":42" {
					t.Error("audit attribution lost")
				}
			})).ServeHTTP(httptest.NewRecorder(), req)
			if authRequest(h, "GET", "/api/summary", nil, session).Code != 200 {
				t.Fatal("summary unavailable")
			}
			logout := authRequest(h, "POST", "/logout", url.Values{"csrf": {hiddenToken(t, page.Body.String())}}, session)
			if logout.Code != 303 || authRequest(h, "GET", "/api/summary", nil, session).Code != 401 {
				t.Fatal("logout failed")
			}
			signIn(t, h)
		})
	}
}

func TestIdentityCallbackBinding(t *testing.T) {
	identityEnv(t)
	opts, err := OptionsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(opts)
	h := s.handler()
	cookie, q := startIdentityFlow(t, h, opts.providers[0], "https://example.com")
	if s.pending[cookie.Value].next != "/" {
		t.Fatal("external return URL retained")
	}
	path := "/login/github/callback?state=" + q.Get("state")
	other, _ := startIdentityFlow(t, h, opts.providers[0], "/")
	for _, tc := range []struct {
		path    string
		cookies []*http.Cookie
	}{
		{path, nil},
		{path, []*http.Cookie{other}},
		{path + "invalid", []*http.Cookie{cookie}},
		{strings.Replace(path, "github", "google", 1), []*http.Cookie{cookie}},
	} {
		if rec := authRequest(h, "GET", tc.path, nil, tc.cookies...); rec.Code != 403 {
			t.Fatalf("unexpected callback status %d", rec.Code)
		}
	}
	pending := s.pending[cookie.Value]
	pending.expires = time.Now().Add(-time.Second)
	s.pending[cookie.Value] = pending
	if authRequest(h, "GET", path, nil, cookie).Code != 403 {
		t.Fatal("expired flow accepted")
	}
	if len(s.sessions) != 0 {
		t.Fatal("unexpected active session")
	}
}
