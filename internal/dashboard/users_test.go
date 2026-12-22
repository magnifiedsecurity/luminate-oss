package dashboard

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"luminate/internal/store"
)

func TestUsersDirectory(t *testing.T) {
	s := authTestServer()
	s.opts.providers = []identityProvider{
		{Name: "github", Label: "GitHub", allowed: map[string]bool{"42": true}},
		{Name: "google", Label: "Google", allowed: map[string]bool{"42": true, "Case+ID": true}},
	}
	s.opts.Tokens = store.NewGatewayTokens(t.TempDir())
	dir := t.TempDir()
	s.opts.Stores = []StoreRef{{Name: "demo", Path: dir}}
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := s.handler()
	admin := signIn(t, h)
	github := providerSession(t, s, "github:42")
	google := providerSession(t, s, "google:42")
	_, ghID := issueTokenInBrowser(t, s, github, "github:42")
	_, goID := issueTokenInBrowser(t, s, google, "google:42")
	for _, actor := range []store.Attribution{
		{GatewayUser: "github:42", TokenID: ghID},
		{GatewayUser: "shared"}, {GatewayUser: "local:admin", TokenID: "local"},
		{GatewayUser: "google:removed", TokenID: "removed"},
	} {
		req := store.Request{Attribution: actor, SessionID: "same", Source: "proxy:req:/v1/responses"}
		if err := st.AddFindingsAndRequest([]store.Finding{{RuleName: "rule"}}, req); err != nil {
			t.Fatal(err)
		}
	}
	get := func(cookie *http.Cookie, path string, want int) string {
		t.Helper()
		rec := authRequest(h, "GET", path, nil, cookie)
		if rec.Code != want {
			t.Fatalf("GET %s returned %d, want %d", path, rec.Code, want)
		}
		return html.UnescapeString(rec.Body.String())
	}
	if rec := authRequest(h, "GET", "/users", nil); rec.Code != http.StatusSeeOther {
		t.Fatal("anonymous directory access")
	}
	for _, cookie := range []*http.Cookie{github, google} {
		get(cookie, "/users?q=github", http.StatusForbidden)
		if page := get(cookie, "/", 200); strings.Contains(page, `href="/users"`) || strings.Contains(page, "Recent user activity") {
			t.Fatal("user received the administrator directory")
		}
	}
	if rec := authRequest(h, "POST", "/users", nil, admin); rec.Code != http.StatusMethodNotAllowed {
		t.Fatal("directory must be read-only")
	}
	dashboard := get(admin, "/", 200)
	for _, want := range []string{`href="/users"`, "1 with activity", "Recent user activity", "Sessions for github:42"} {
		if !strings.Contains(dashboard, want) {
			t.Errorf("admin dashboard missing %q", want)
		}
	}
	directory := get(admin, "/users", 200)
	for _, want := range []string{"Approved accounts (3)", "google:Case+ID", "google:42", "github:42", "No activity",
		`aria-label="Sessions for github:42">1`, `aria-label="Findings for google:42">0`, `aria-label="Tokens for github:42">1`} {
		if !strings.Contains(directory, want) {
			t.Errorf("directory missing %q", want)
		}
	}
	for _, banned := range []string{"google:removed", "local:admin", ghID, goID} {
		if strings.Contains(directory, banned) {
			t.Error("unexpected directory entry or token ID")
		}
	}
	search := get(admin, "/users?q=google", 200)
	if strings.Contains(search, "github:42") || !strings.Contains(search, "google:42") {
		t.Fatal("account search did not filter the directory")
	}
	filter := "/tokens?user=" + url.QueryEscape("github:42")
	if page := get(admin, filter, 200); !strings.Contains(page, ghID) || strings.Contains(page, goID) {
		t.Fatal("administrator token filter failed")
	}
	if page := get(google, filter, 200); strings.Contains(page, ghID) || !strings.Contains(page, goID) || strings.Contains(page, "github:42") {
		t.Fatal("account filter bypassed token ownership")
	}
	if err := s.opts.Tokens.RevokeAsAdmin(ghID); err != nil {
		t.Fatal(err)
	}
	if page := get(admin, "/users", 200); !strings.Contains(page, `aria-label="Tokens for github:42">0`) || !strings.Contains(page, `aria-label="Sessions for github:42">1`) {
		t.Fatal("token counts must refresh independently of retained session history")
	}
}

func TestUserActivityOrdering(t *testing.T) {
	p := identityProvider{Name: "github", Label: "GitHub", allowed: map[string]bool{"1": true, "2": true, "3": true}}
	var snap Snapshot
	for i, id := range []string{"2", "1", "2"} {
		snap.Sessions = append(snap.Sessions, SessionRow{
			Attribution: store.Attribution{GatewayUser: "github:" + id, TokenID: "token"},
			SortTime:    time.Unix(int64(i), 0),
		})
	}
	snap.buildUsers([]identityProvider{p})
	if snap.UsersWithTraffic != 2 || len(snap.Users) != 3 || snap.Users[0].Account != "github:2" || snap.Users[0].Sessions != 2 || snap.Users[2].Sessions != 0 {
		t.Fatalf("unexpected users: %+v", snap.Users)
	}
}
