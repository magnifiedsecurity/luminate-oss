package dashboard

import (
	"context"
	"crypto/tls"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Rendering and handler tests that bypass login explicitly opt into the
// administrator view. Authorization tests use the full handler and a session.
func (s *server) adminRoutesForTest() http.Handler {
	h := s.routes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), authenticatedUserKey{}, dashboardUser{actor: "admin", admin: true})
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) snapshot() Snapshot {
	return s.snapshotFor(dashboardUser{actor: "admin", admin: true})
}

func authTestServer() *server {
	return newServer(Options{Username: "admin", Password: "password"})
}

func authRequest(handler http.Handler, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func hiddenToken(t *testing.T, body string) string {
	t.Helper()
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatal("CSRF token missing from form")
	}
	return html.UnescapeString(match[1])
}

func loginForm(t *testing.T, handler http.Handler) (url.Values, *http.Cookie) {
	t.Helper()
	page := authRequest(handler, "GET", "/login", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("login page status = %d", page.Code)
	}
	return url.Values{"username": {"admin"}, "password": {"password"}, "csrf": {hiddenToken(t, page.Body.String())}}, page.Result().Cookies()[0]
}

func signIn(t *testing.T, handler http.Handler) *http.Cookie {
	t.Helper()
	form, challenge := loginForm(t, handler)
	response := authRequest(handler, "POST", "/login", form, challenge)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d: %s", response.Code, response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if strings.HasSuffix(cookie.Name, "luminate_session") {
			return cookie
		}
	}
	t.Fatal("login did not issue a session")
	return nil
}

func TestDashboardFaviconDoesNotInvalidateLogin(t *testing.T) {
	handler := authTestServer().handler()
	form, cookie := loginForm(t, handler)
	// Browsers request this automatically after rendering the sign-in page.
	favicon := authRequest(handler, "GET", "/favicon.ico", nil, cookie)
	if favicon.Code != http.StatusNoContent || len(favicon.Result().Cookies()) != 0 {
		t.Fatalf("favicon must not redirect to login or replace its cookie: status=%d", favicon.Code)
	}
	if got := authRequest(handler, "POST", "/login", form, cookie).Code; got != http.StatusSeeOther {
		t.Fatalf("login after favicon request = %d", got)
	}
}

func TestDashboardLoginSurvivesAnotherLoginPage(t *testing.T) {
	handler := authTestServer().handler()
	form, cookie := loginForm(t, handler)
	secondPage := authRequest(handler, "GET", "/login", nil, cookie)
	if got := hiddenToken(t, secondPage.Body.String()); got != form.Get("csrf") {
		t.Fatal("opening another login page invalidated the original form")
	}
	for _, updated := range secondPage.Result().Cookies() {
		if updated.Name == cookie.Name {
			cookie = updated
		}
	}
	if got := authRequest(handler, "POST", "/login", form, cookie).Code; got != http.StatusSeeOther {
		t.Fatalf("original login form after second page = %d", got)
	}
}

func TestDashboardLoginReplacesInvalidChallengeCookies(t *testing.T) {
	for _, scenario := range []string{"expired", "forged"} {
		t.Run(scenario, func(t *testing.T) {
			s := authTestServer()
			handler := s.handler()
			_, cookie := loginForm(t, handler)
			if scenario == "expired" {
				cookie.Value = "1.nonce." + s.signLoginToken("1.nonce")
			} else {
				cookie.Value += "tampered"
			}
			page := authRequest(handler, "GET", "/login", nil, cookie)
			form := url.Values{"username": {"admin"}, "password": {"password"}, "csrf": {hiddenToken(t, page.Body.String())}}
			if form.Get("csrf") == cookie.Value || len(page.Result().Cookies()) == 0 {
				t.Fatal("invalid challenge cookie was not replaced")
			}
			if got := authRequest(handler, "POST", "/login", form, page.Result().Cookies()[0]).Code; got != http.StatusSeeOther {
				t.Fatalf("login using replacement challenge = %d", got)
			}
		})
	}
}

func TestDashboardAuthenticationRequired(t *testing.T) {
	handler := authTestServer().handler()
	for _, path := range []string{"/", "/findings", "/findings/id", "/requests", "/requests/id", "/sessions", "/rules", "/rules/new", "/rules/openai/id", "/assets/dashboard.js"} {
		rec := authRequest(handler, "GET", path, nil)
		if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?next=") || rec.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("unauthenticated GET %s = %d, headers %v", path, rec.Code, rec.Header())
		}
	}
	for _, path := range []string{"/rules/new", "/rules/bulk", "/rules/openai/id/delete", "/findings/id", "/findings/bulk", "/logout"} {
		if got := authRequest(handler, "POST", path, nil).Code; got != http.StatusUnauthorized {
			t.Fatalf("unauthenticated POST %s = %d", path, got)
		}
	}
	if got := authRequest(handler, "GET", "/api/summary", nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status = %d", got)
	}
	if got := authRequest(handler, "GET", "/healthz", nil).Code; got != http.StatusOK {
		t.Fatalf("health status = %d", got)
	}
	for _, path := range []string{"/", "/login", "/api/summary"} {
		if got := authRequest(newServer(Options{}).handler(), "GET", path, nil).Code; got != http.StatusServiceUnavailable {
			t.Fatalf("missing credentials should fail closed at %s: %d", path, got)
		}
	}
}

func TestDashboardLoginLogoutAndReplay(t *testing.T) {
	s := authTestServer()
	handler := s.handler()
	cookie := signIn(t, handler)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != 28800 {
		t.Fatalf("unexpected local session cookie attributes: %+v", cookie)
	}
	for _, path := range []string{"/", "/findings", "/requests", "/rules", "/api/summary"} {
		page := authRequest(handler, "GET", path, nil, cookie)
		if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("authenticated GET %s = %d", path, page.Code)
		}
	}
	page := authRequest(handler, "GET", "/", nil, cookie)
	if !strings.Contains(page.Body.String(), `action="/logout"`) || !strings.Contains(page.Body.String(), ">admin</span>") {
		t.Fatal("dashboard is missing account/sign-out controls")
	}
	if got := authRequest(handler, "GET", "/logout", nil, cookie).Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout = %d", got)
	}
	if got := authRequest(handler, "POST", "/logout", nil, cookie).Code; got != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d", got)
	}
	logout := authRequest(handler, "POST", "/logout", url.Values{"csrf": {hiddenToken(t, page.Body.String())}}, cookie)
	if logout.Code != http.StatusSeeOther || logout.Header().Get("Location") != "/login" || logout.Result().Cookies()[0].MaxAge != -1 {
		t.Fatalf("logout failed: %d %v", logout.Code, logout.Header())
	}
	if got := authRequest(handler, "GET", "/api/summary", nil, cookie).Code; got != http.StatusUnauthorized {
		t.Fatalf("revoked session was accepted: %d", got)
	}
}

func TestDashboardSessionExpiryRotationAndRestart(t *testing.T) {
	s := authTestServer()
	handler := s.handler()
	oldCookie := signIn(t, handler)
	form, challenge := loginForm(t, handler)
	response := authRequest(handler, "POST", "/login", form, oldCookie, challenge)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("second login = %d", response.Code)
	}
	newCookie := response.Result().Cookies()[0]
	if newCookie.Value == oldCookie.Value || authRequest(handler, "GET", "/api/summary", nil, oldCookie).Code != http.StatusUnauthorized {
		t.Fatal("login failed to rotate and revoke the old session")
	}
	s.sessions[newCookie.Value] = loginSession{actor: "admin", expires: time.Now().Add(-time.Second)}
	if got := authRequest(handler, "GET", "/api/summary", nil, newCookie).Code; got != http.StatusUnauthorized {
		t.Fatalf("expired session = %d", got)
	}
	if got := authRequest(authTestServer().handler(), "GET", "/api/summary", nil, oldCookie).Code; got != http.StatusUnauthorized {
		t.Fatalf("session survived server restart = %d", got)
	}
}

func TestDashboardLoginRejectsBadCredentialsAndCSRF(t *testing.T) {
	for _, scenario := range []string{"bad username", "bad password", "missing token", "missing cookie", "forged token", "expired token", "token from another server"} {
		t.Run(scenario, func(t *testing.T) {
			s := authTestServer()
			handler := s.handler()
			form, cookie := loginForm(t, handler)
			want := http.StatusForbidden
			switch scenario {
			case "bad username":
				form.Set("username", "intruder")
				want = http.StatusUnauthorized
			case "bad password":
				form.Set("password", "wrong")
				want = http.StatusUnauthorized
			case "missing token":
				form.Del("csrf")
			case "missing cookie":
				cookie.Value = ""
			case "forged token":
				cookie.Value += "tampered"
				form.Set("csrf", cookie.Value)
			case "expired token":
				payload := "1.nonce"
				cookie.Value = payload + "." + s.signLoginToken(payload)
				form.Set("csrf", cookie.Value)
			case "token from another server":
				form, cookie = loginForm(t, authTestServer().handler())
			}
			rec := authRequest(handler, "POST", "/login", form, cookie)
			if rec.Code != want || len(s.sessions) != 0 {
				t.Fatalf("status = %d, want %d; sessions = %d", rec.Code, want, len(s.sessions))
			}
		})
	}
}

func TestDashboardLoginRateLimitAndRecovery(t *testing.T) {
	s := authTestServer()
	handler := s.handler()
	for i := 0; i < loginBurst; i++ {
		form, cookie := loginForm(t, handler)
		form.Set("password", "wrong")
		if got := authRequest(handler, "POST", "/login", form, cookie).Code; got != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d", i, got)
		}
	}
	form, cookie := loginForm(t, handler)
	rec := authRequest(handler, "POST", "/login", form, cookie)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limiting failed: %d %v", rec.Code, rec.Header())
	}
	s.refilled = time.Now().Add(-loginRefill)
	signIn(t, handler)
}

func TestDashboardBasicAuthAndActor(t *testing.T) {
	s := authTestServer()
	for _, password := range []string{"wrong", "password"} {
		req := httptest.NewRequest("GET", "/api/summary", nil)
		req.SetBasicAuth("admin", password)
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if password == "password" {
			want = http.StatusOK
		}
		if rec.Code != want {
			t.Fatalf("Basic auth status = %d, want %d", rec.Code, want)
		}
	}
	cookie := signIn(t, s.handler())
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	req.SetBasicAuth("spoofed-audit-user", "wrong")
	s.auth(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if actorFromRequest(r) != "admin" {
			t.Fatal("audit identity does not match the authenticated session")
		}
	})).ServeHTTP(httptest.NewRecorder(), req)
}

func TestDashboardLoginReturnTargets(t *testing.T) {
	for _, target := range []string{"https://evil.example", "//evil.example", "/%2fevil.example", "/%5cevil.example", "/\\evil.example", "/login", "/logout", "/%0d%0aLocation:evil"} {
		s := authTestServer()
		handler := s.handler()
		form, cookie := loginForm(t, handler)
		form.Set("next", target)
		rec := authRequest(handler, "POST", "/login", form, cookie)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
			t.Fatalf("unsafe redirect %q accepted: %d %q", target, rec.Code, rec.Header().Get("Location"))
		}
	}
	handler := authTestServer().handler()
	form, cookie := loginForm(t, handler)
	form.Set("next", "/findings?provider=openai&review=unreviewed")
	rec := authRequest(handler, "POST", "/login", form, cookie)
	if rec.Header().Get("Location") != form.Get("next") {
		t.Fatal("login did not preserve the local destination and filters")
	}
}

func TestDashboardCookiesAndCrossOriginProtection(t *testing.T) {
	for _, secure := range []bool{false, true} {
		s := authTestServer()
		s.opts.CookieSecure = secure
		cookie := signIn(t, s.handler())
		if cookie.Secure != secure || strings.HasPrefix(cookie.Name, "__Host-") != secure {
			t.Fatalf("secure=%v cookie=%+v", secure, cookie)
		}
	}
	s := authTestServer()
	handler := s.handler()
	form, cookie := loginForm(t, handler)
	req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login = %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-User", "admin")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Result().Cookies()[0].Secure {
		t.Fatal("untrusted forwarded headers changed login/cookie behavior")
	}
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !rec.Result().Cookies()[0].Secure {
		t.Fatal("direct TLS must use Secure cookies")
	}
}

func TestDashboardHTTPLoginWithoutFetchMetadata(t *testing.T) {
	for _, origin := range []string{"http://10.10.100.230:9090", "https://evil.example", "null"} {
		handler := authTestServer().handler()
		form, cookie := loginForm(t, handler)
		req := httptest.NewRequest("POST", "http://10.10.100.230:9090/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		want := http.StatusForbidden
		if origin == "http://10.10.100.230:9090" {
			want = http.StatusSeeOther
		}
		if rec.Code != want {
			t.Fatalf("HTTP login with Origin %q and no Sec-Fetch-Site = %d, want %d", origin, rec.Code, want)
		}
	}
}

func TestDashboardLoginBehindTLSReverseProxy(t *testing.T) {
	s := authTestServer()
	s.opts.CookieSecure = true
	backend := httptest.NewServer(s.handler())
	defer backend.Close()
	target, _ := url.Parse(backend.URL)
	frontend := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer frontend.Close()
	client := frontend.Client()
	client.Jar, _ = cookiejar.New(nil)
	page, err := client.Get(frontend.URL + "/rules")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || page.Request.URL.Path != "/login" {
		t.Fatalf("expected login redirect: %v, %s", err, page.Request.URL)
	}
	form := url.Values{"username": {"admin"}, "password": {"password"}, "csrf": {hiddenToken(t, string(body))}, "next": {"/rules"}}
	req, _ := http.NewRequest("POST", frontend.URL+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", frontend.URL)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Request.URL.Path != "/rules" {
		t.Fatalf("proxied login failed: status %d at %s", response.StatusCode, response.Request.URL)
	}
	response, err = client.Get(frontend.URL + "/api/summary")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("proxied cookie authentication = %d", response.StatusCode)
	}
}

func TestDashboardAuthEnvironment(t *testing.T) {
	t.Setenv("LUMINATE_UI_USERNAME", "admin")
	t.Setenv("LUMINATE_UI_PASSWORD", "password")
	t.Setenv("LUMINATE_UI_ADDR", "127.0.0.1:9090")
	for _, tc := range []struct {
		publicURL, override string
		secure, invalid     bool
	}{
		{"", "", false, false},
		{"http://localhost:9090", "", false, false},
		{"https://dashboard.example", "", true, false},
		{"", "true", true, false},
		{"https://dashboard.example", "false", false, false},
		{"", "invalid", false, true},
	} {
		t.Setenv("LUMINATE_DASHBOARD_PUBLIC_URL", tc.publicURL)
		t.Setenv("LUMINATE_UI_COOKIE_SECURE", tc.override)
		opts, err := OptionsFromEnv()
		if (err != nil) != tc.invalid || (err == nil && opts.CookieSecure != tc.secure) {
			t.Fatalf("configuration %+v: secure=%v err=%v", tc, opts.CookieSecure, err)
		}
	}
	t.Setenv("LUMINATE_UI_COOKIE_SECURE", "")
	for _, credentials := range [][2]string{{"", ""}, {"admin", ""}, {"", "password"}} {
		t.Setenv("LUMINATE_UI_USERNAME", credentials[0])
		t.Setenv("LUMINATE_UI_PASSWORD", credentials[1])
		if _, err := OptionsFromEnv(); err == nil {
			t.Fatal("local installs must also require complete credentials")
		}
	}
}

func TestDashboardFormTokensAreSessionBound(t *testing.T) {
	s := authTestServer()
	handler := s.handler()
	first, second := signIn(t, handler), signIn(t, handler)
	page := authRequest(handler, "GET", "/rules/new", nil, first)
	token := hiddenToken(t, page.Body.String())
	if strings.Contains(page.Body.String(), s.csrfKey) || strings.Contains(page.Body.String(), first.Value) {
		t.Fatal("rendered form exposed a server key or session cookie")
	}
	form := url.Values{"csrf": {token}}
	if got := authRequest(handler, "POST", "/logout", form, second).Code; got != http.StatusForbidden {
		t.Fatalf("token from another session returned %d", got)
	}
	if got := authRequest(handler, "POST", "/logout?"+form.Encode(), nil, first).Code; got != http.StatusForbidden {
		t.Fatalf("token in query returned %d", got)
	}
	if got := authRequest(handler, "POST", "/logout", form, first).Code; got != http.StatusSeeOther {
		t.Fatalf("token from the current session returned %d", got)
	}
}

func TestDashboardProductName(t *testing.T) {
	handler := authTestServer().handler()
	login := authRequest(handler, "GET", "/login", nil).Body.String()
	dashboard := authRequest(handler, "GET", "/", nil, signIn(t, handler)).Body.String()
	if !strings.Contains(login, "<title>Sign in - Luminate</title>") || !strings.Contains(login, `<p class="brand">Luminate</p>`) {
		t.Error("unexpected sign-in branding")
	}
	if !strings.Contains(dashboard, "<title>Luminate - Dashboard</title>") || !strings.Contains(dashboard, `<span class="brand-product">Luminate</span>`) {
		t.Error("unexpected dashboard branding")
	}
}

func TestDashboardRejectsExamplePassword(t *testing.T) {
	t.Setenv("LUMINATE_UI_USERNAME", "admin")
	for _, password := range []string{"   ", "replace-with-a-separate-long-random-password"} {
		t.Setenv("LUMINATE_UI_PASSWORD", password)
		if _, err := OptionsFromEnv(); err == nil {
			t.Error("accepted placeholder dashboard password")
		}
	}
}
