package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"luminate/internal/store"
)

func providerSession(t *testing.T, s *server, actor string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if !s.startSession(rec, httptest.NewRequest("GET", "/", nil), actor) {
		t.Fatal("start session")
	}
	return rec.Result().Cookies()[0]
}

func TestDashboardAccountBoundaries(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	writeRulesForTest(t, dir, []store.Rule{{Name: "unseen_rule", Pattern: "private_regex"}})
	s := authTestServer()
	s.opts.Stores = []StoreRef{{Name: "demo", Path: dir}, {Name: "unused_provider", Path: t.TempDir()}}
	tokenDir := t.TempDir()
	s.opts.Tokens = store.NewGatewayTokens(tokenDir)
	h := s.handler()
	admin := signIn(t, h)
	github := providerSession(t, s, "github:42")
	google := providerSession(t, s, "google:42")
	empty := providerSession(t, s, "google:421")
	ghSecret, ghID := issueTokenInBrowser(t, s, github, "github:42")
	goSecret, goID := issueTokenInBrowser(t, s, google, "google:42")

	add := func(owner, token, name string) {
		t.Helper()
		req := store.Request{
			Attribution: store.Attribution{GatewayUser: owner, TokenID: token},
			Direction:   "request", Source: "proxy:req:/v1/responses",
			TransactionID: "reused", SessionID: "same", ResponseID: "same", DataPreview: name,
		}
		if err := st.AddFindingsAndRequest([]store.Finding{{Source: req.Source, RuleName: name, Snippet: name}}, req); err != nil {
			t.Fatal(err)
		}
	}
	add("github:42", ghID, "github_only")
	add("google:42", goID, "google_only")
	add("local:admin", "admin-id", "local_only")
	add("shared", "", "shared_only")
	add("anonymous", "", "anonymous_only")
	add("", "", "legacy_only")
	add("github:42", "", "incomplete_only")

	checkSummary := func(cookie *http.Cookie, count int) {
		t.Helper()
		rec := authRequest(h, "GET", "/api/summary?scope=all&admin=true", nil, cookie)
		var stats Stats
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &stats) != nil ||
			stats.TotalRequests != count || stats.TotalFindings != count || stats.TotalSessions != count {
			t.Fatalf("summary got %+v, want %d of each", stats, count)
		}
	}
	checkSummary(admin, 7)
	checkSummary(empty, 0)
	if page := authRequest(h, "GET", "/", nil, empty).Body.String(); !strings.Contains(page, "create a token") || strings.Contains(page, "google_only") {
		t.Fatal("new user must see setup help and no other account's activity")
	}
	for _, tc := range []struct {
		cookie                     *http.Cookie
		owner, own, other, otherID string
	}{
		{github, "github:42", "github_only", "google_only", goID},
		{google, "google:42", "google_only", "github_only", ghID},
	} {
		checkSummary(tc.cookie, 1)
		for _, path := range []string{"/", "/findings", "/requests", "/tokens", "/findings?admin=true&scope=all", "/requests?user=admin"} {
			page := authRequest(h, "GET", path, nil, tc.cookie)
			body := page.Body.String()
			if page.Code != 200 || !strings.Contains(body, tc.owner) || !strings.Contains(body, ">User</span>") {
				t.Fatalf("%s missing user identity at %s", tc.owner, path)
			}
			for _, forbidden := range []string{tc.other, tc.otherID, "shared_only", "legacy_only", "anonymous_only", "incomplete_only", "local_only", "unused_provider", "unseen_rule", "private_regex", `href="/rules`, `action="/findings/`, `name="selected_finding"`, ghSecret, goSecret} {
				if strings.Contains(body, forbidden) {
					t.Fatalf("%s leaked data or controls at %s", tc.owner, path)
				}
			}
			if (path == "/" || path == "/findings") && !strings.Contains(body, tc.own) {
				t.Fatalf("own finding missing at %s", path)
			}
		}
		for _, sess := range s.snapshot().Sessions {
			status := 404
			if sess.GatewayUser == tc.owner && sess.TokenID != "" {
				status = 200
			}
			for _, path := range []string{sess.URL, sess.TraceURL, "/requests/" + sess.Inspections[0].ID, "/findings/" + sess.Findings[0].ID} {
				rec := authRequest(h, "GET", path, nil, tc.cookie)
				if rec.Code != status || strings.Contains(rec.Body.String(), tc.other) || strings.Contains(rec.Body.String(), `name="review_status"`) {
					t.Fatalf("incorrect access to %s for %s, got %d want %d", path, tc.owner, rec.Code, status)
				}
			}
		}
	}
	adminTokens := authRequest(h, "GET", "/tokens", nil, admin).Body.String()
	for _, want := range []string{ghID, goID, "github:42", "google:42"} {
		if !strings.Contains(adminTokens, want) {
			t.Fatal("administrator missing token metadata")
		}
	}
	if strings.Contains(adminTokens, ghSecret) || strings.Contains(adminTokens, goSecret) {
		t.Fatal("administrator received raw credentials")
	}
	if strings.Count(adminTokens, `class="revoke-token"`) != 2 || strings.Contains(adminTokens, "View only") {
		t.Fatal("admin must have a revoke action for each user token")
	}
	reader := store.NewGatewayTokens(tokenDir)
	form := url.Values{"action": {"revoke"}, "id": {ghID}, "admin": {"true"}, "owner": {"github:42"}}
	if authRequest(h, "POST", "/tokens", form, admin).Code != http.StatusForbidden {
		t.Fatal("admin revocation requires CSRF protection")
	}
	form.Set("csrf", hiddenToken(t, authRequest(h, "GET", "/tokens", nil, google).Body.String()))
	authRequest(h, "POST", "/tokens", form, google)
	if _, ok := reader.Authenticate(ghSecret); !ok {
		t.Fatal("another user revoked the GitHub token")
	}
	form.Set("csrf", hiddenToken(t, adminTokens))
	if authRequest(h, "POST", "/tokens", form, admin).Code != http.StatusSeeOther {
		t.Fatal("admin revocation failed")
	}
	if _, ok := reader.Authenticate(ghSecret); ok {
		t.Fatal("gateway accepted a token revoked by admin")
	}
	if _, ok := reader.Authenticate(goSecret); !ok {
		t.Fatal("admin revocation affected an unrelated token")
	}
	if strings.Contains(authRequest(h, "GET", "/tokens", nil, github).Body.String(), ghID) {
		t.Fatal("revoked token still listed for owner")
	}
	add("github:42", "second-id", "new_traffic")
	checkSummary(github, 2)
	checkSummary(google, 1)
	checkSummary(admin, 8)
}

func TestAdminOnlyActions(t *testing.T) {
	dir := t.TempDir()
	s := newServer(Options{Username: "operator", Password: "password", Stores: []StoreRef{{Name: "demo", Path: dir}}})
	h := s.handler()
	writeFindingsForTest(t, dir, []store.Finding{{
		ID: "own", RuleName: "rule", Attribution: store.Attribution{GatewayUser: "github:1", TokenID: "one"},
	}})
	user := providerSession(t, s, "github:1")
	csrf := hiddenToken(t, authRequest(h, "GET", "/findings", nil, user).Body.String())
	for _, path := range []string{"/rules", "/rules/new", "/rules/bulk", "/rules/demo/rule", "/rules/demo/rule/test", "/rules/demo/rule/delete", "/rules/demo/rule/update", "/findings/bulk", "/findings/own"} {
		if strings.HasPrefix(path, "/rules") {
			req := httptest.NewRequest("GET", path, nil)
			req.SetBasicAuth("operator", "password")
			req.Header.Set("X-Forwarded-User", "operator")
			req.AddCookie(user)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 403 {
				t.Fatalf("user session must take precedence at %s, got %d", path, rec.Code)
			}
		}
		form := url.Values{"csrf": {csrf}, "provider": {"demo"}, "review_status": {"false_positive"}, "selected_finding": {"demo|own"}, "bulk_action": {"false_positive"}, "role": {"admin"}}
		if rec := authRequest(h, "POST", path, form, user); rec.Code != 403 {
			t.Fatalf("user could reach privileged handler %s, got %d", path, rec.Code)
		}
	}
	if got := s.snapshot().Findings[0].ReviewStatus; got != "unreviewed" {
		t.Fatalf("review changed: %s", got)
	}
	req := httptest.NewRequest("GET", "/rules", nil)
	req.SetBasicAuth("operator", "password")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), ">Admin</span>") {
		t.Fatal("configured local username must have admin access")
	}
}
