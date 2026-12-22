package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"luminate/internal/store"
)

func issueTokenInBrowser(t *testing.T, s *server, cookie *http.Cookie, owner string) (string, string) {
	t.Helper()
	h := s.handler()
	page := authRequest(h, "GET", "/tokens", nil, cookie)
	if page.Code != 200 || !strings.Contains(page.Body.String(), owner) {
		t.Fatal("missing token owner")
	}
	form := url.Values{"name": {"Work laptop"}, "action": {"create"}, "owner": {"someone-else"}}
	if authRequest(h, "POST", "/tokens", form, cookie).Code != 403 {
		t.Fatal("issued without CSRF")
	}
	form.Set("csrf", hiddenToken(t, page.Body.String()))
	rec := authRequest(h, "POST", "/tokens", form, cookie)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("expected non-cacheable issuance page")
	}
	secret := regexp.MustCompile(`lum_pat_[A-Za-z0-9_-]{43}`).FindString(rec.Body.String())
	actor, ok := s.opts.Tokens.Authenticate(secret)
	if !ok || actor.GatewayUser != owner {
		t.Fatal("new token was not bound to authenticated owner")
	}
	listed := authRequest(h, "GET", "/tokens", nil, cookie).Body.String()
	if strings.Contains(listed, secret) || !strings.Contains(listed, actor.TokenID) {
		t.Fatal("token listing must return only public metadata")
	}
	return secret, actor.TokenID
}

func TestPersonalTokenManagement(t *testing.T) {
	s := authTestServer()
	s.opts.Tokens = store.NewGatewayTokens(t.TempDir())
	h := s.handler()
	if authRequest(h, "GET", "/tokens", nil).Code != 303 || authRequest(h, "POST", "/tokens", nil).Code != 401 {
		t.Fatal("anonymous access to token management")
	}
	basic := httptest.NewRequest("GET", "/tokens", nil)
	basic.SetBasicAuth("admin", "password")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, basic)
	if rec.Code != 403 {
		t.Fatal("expected interactive session requirement")
	}
	cookie := signIn(t, h)
	secret, id := issueTokenInBrowser(t, s, cookie, "local:admin")
	outsider := httptest.NewRecorder()
	if !s.startSession(outsider, httptest.NewRequest("GET", "/", nil), "google:42") {
		t.Fatal("session failed")
	}
	other := outsider.Result().Cookies()[0]
	for _, user := range []*http.Cookie{other, cookie} {
		page := authRequest(h, "GET", "/tokens", nil, user)
		if user == other && strings.Contains(page.Body.String(), id) {
			t.Fatal("cross-owner token listing")
		}
		form := url.Values{"action": {"revoke"}, "id": {id}, "csrf": {hiddenToken(t, page.Body.String())}}
		if authRequest(h, "POST", "/tokens", form, user).Code != 303 {
			t.Fatal("revoke failed")
		}
		if _, ok := s.opts.Tokens.Authenticate(secret); ok != (user == other) {
			t.Fatal("revoke must apply only to the owner")
		}
	}
}

func TestSessionAttributionIsolation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := authTestServer()
	s.opts.Stores = []StoreRef{{Name: "demo", Path: dir}}
	actors := []store.Attribution{
		{GatewayUser: "github:42", TokenID: "github-first"},
		{GatewayUser: "google:42", TokenID: "google-first"},
		{GatewayUser: "github:42", TokenID: "github-second"},
		{GatewayUser: "anonymous"}, {GatewayUser: "shared"}, {},
	}
	for _, actor := range actors {
		req := store.Request{Attribution: actor, Source: "proxy:req:/v1/responses", Direction: "request", SessionID: "same", TransactionID: "reused", ResponseID: "response", ParentResponseID: "response"}
		if err := st.AddFindingsAndRequest([]store.Finding{{RuleName: "demo", Source: req.Source}}, req); err != nil {
			t.Fatal(err)
		}
	}
	snap := s.snapshot()
	if len(snap.Sessions) != len(actors) {
		t.Fatalf("combined unrelated traffic into %d sessions", len(snap.Sessions))
	}
	h := s.handler()
	cookie := signIn(t, h)
	for _, row := range snap.Sessions {
		if len(row.Findings) != 1 || row.Findings[0].Attribution != row.Attribution || row.Inspections[0].SessionURL != row.URL {
			t.Fatal("incorrect grouping or finding association")
		}
		if row.TokenID == "" {
			continue
		}
		for _, path := range []string{row.URL, row.TraceURL, "/findings/" + row.Findings[0].ID, "/requests/" + row.Inspections[0].ID} {
			page := authRequest(h, "GET", path, nil, cookie)
			if page.Code != 200 || !strings.Contains(page.Body.String(), row.TokenID) || !strings.Contains(page.Body.String(), row.GatewayUser) {
				t.Fatalf("missing attribution at %s", path)
			}
		}
		if len(filterSessions(snap.Sessions, Filters{Query: row.TokenID})) != 1 || len(filterFindings(snap.Findings, Filters{Query: row.TokenID})) != 1 {
			t.Fatal("public token ID search failed")
		}
	}
	if len(filterSessions(snap.Sessions, Filters{Query: "github:42"})) != 2 || len(filterFindings(snap.Findings, Filters{Query: "google:42"})) != 1 {
		t.Fatal("gateway account search failed")
	}
}

func TestExactTrafficFiltersIgnoreClientData(t *testing.T) {
	actor := store.Attribution{GatewayUser: "google:Abc", TokenID: "IDENTIFIER"}
	session := SessionRow{Attribution: actor, ID: "user:github:42 token:other"}
	finding := FindingRow{Attribution: actor, Snippet: session.ID}
	for query, want := range map[string]int{"user:github:42": 0, "token:other": 0, "token:identifier": 1, "user:google:Abc": 1, "user:google:abc": 0} {
		f := Filters{Query: query}
		if len(filterSessions([]SessionRow{session}, f)) != want || len(filterFindings([]FindingRow{finding}, f)) != want {
			t.Errorf("incorrect attribution filter %q", query)
		}
	}
}
