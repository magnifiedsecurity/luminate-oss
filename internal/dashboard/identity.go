package dashboard

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type identityProvider struct {
	Name, Label                     string
	clientID, secret, callback      string
	authorizeURL, tokenURL, userURL string
	allowed                         map[string]bool
}

func (p identityProvider) path() string { return "/login/" + p.Name }

func identityProvidersFromEnv(secure bool) ([]identityProvider, error) {
	var enabled []identityProvider
	for _, p := range []identityProvider{
		{Name: "github", Label: "GitHub", authorizeURL: "https://github.com/login/oauth/authorize",
			tokenURL: "https://github.com/login/oauth/access_token", userURL: "https://api.github.com/user"},
		{Name: "google", Label: "Google", authorizeURL: "https://accounts.google.com/o/oauth2/v2/auth",
			tokenURL: "https://oauth2.googleapis.com/token", userURL: "https://openidconnect.googleapis.com/v1/userinfo"},
	} {
		prefix := "LUMINATE_UI_" + strings.ToUpper(p.Name)
		p.clientID = envStr(prefix+"_CLIENT_ID", "")
		p.secret = envStr(prefix+"_CLIENT_SECRET", "")
		ids := envStr(prefix+"_ALLOWED_IDS", "")
		if p.clientID == "" && p.secret == "" && ids == "" {
			continue
		}
		if p.clientID == "" || p.secret == "" {
			return nil, fmt.Errorf("%s_CLIENT_ID and %s_CLIENT_SECRET are both required", prefix, prefix)
		}
		// Never derive a redirect URI from Host or forwarded headers.
		origin, err := url.Parse(envStr("LUMINATE_DASHBOARD_PUBLIC_URL", ""))
		if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.ForceQuery ||
			origin.Fragment != "" || (origin.EscapedPath() != "" && origin.EscapedPath() != "/") {
			return nil, errors.New("identity sign-in requires LUMINATE_DASHBOARD_PUBLIC_URL set to a dashboard origin")
		}
		host := origin.Hostname()
		local := strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
		if !(origin.Scheme == "https" && secure) && !(local && origin.Scheme == "http" && !secure) {
			return nil, errors.New("identity sign-in requires HTTPS and secure cookies except for HTTP on loopback")
		}
		p.callback = origin.Scheme + "://" + origin.Host + p.path() + "/callback"
		p.allowed = make(map[string]bool)
		// With no IDs configured, users can learn their own ID but cannot sign in.
		if ids != "" {
			for _, raw := range strings.Split(ids, ",") {
				id := strings.TrimSpace(raw)
				if !p.validID(id) {
					return nil, fmt.Errorf("invalid account ID in %s_ALLOWED_IDS", prefix)
				}
				p.allowed[id] = true
			}
		}
		enabled = append(enabled, p)
	}
	return enabled, nil
}

func (p identityProvider) validID(id string) bool {
	if p.Name == "github" {
		n, err := strconv.ParseInt(id, 10, 64)
		return err == nil && n > 0 && id == strconv.FormatInt(n, 10)
	}
	// Google's subject is an opaque, case-sensitive identifier.
	if id == "" || len(id) > 255 || strings.ContainsAny(id, "*,@") {
		return false
	}
	for _, c := range id {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

const identityLifetime = 5 * time.Minute

type pendingLogin struct {
	provider, state, verifier, next string
	expires                         time.Time
}

func (s *server) beginIdentityLogin(w http.ResponseWriter, r *http.Request, p identityProvider) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if s.sessionActor(r) != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	now := time.Now()
	flow := pendingLogin{provider: p.Name, state: newToken() + newToken(), verifier: newToken() + newToken(),
		next: loginReturnTo(r.URL.Query().Get("next")), expires: now.Add(identityLifetime)}
	key := newToken() + newToken()
	cookieName := "luminate_login_" + p.Name
	s.authMu.Lock()
	for k, v := range s.pending {
		if !now.Before(v.expires) {
			delete(s.pending, k)
		}
	}
	delete(s.pending, s.requestCookie(r, cookieName))
	if len(s.pending) >= maxSessions {
		s.authMu.Unlock()
		loginRateLimited(w)
		return
	}
	s.pending[key] = flow
	s.authMu.Unlock()
	http.SetCookie(w, s.cookie(r, cookieName, key, identityLifetime))
	challenge := sha256.Sum256([]byte(flow.verifier))
	query := url.Values{
		"client_id": {p.clientID}, "redirect_uri": {p.callback}, "response_type": {"code"},
		"state": {flow.state}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}
	if p.Name == "google" {
		query.Set("scope", "openid email")
	}
	http.Redirect(w, r, p.authorizeURL+"?"+query.Encode(), http.StatusSeeOther)
}

func (s *server) completeIdentityLogin(w http.ResponseWriter, r *http.Request, p identityProvider) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	cookieName := "luminate_login_" + p.Name
	key := s.requestCookie(r, cookieName)
	query := r.URL.Query()
	s.authMu.Lock()
	flow, ok := s.pending[key]
	valid := ok && flow.provider == p.Name && time.Now().Before(flow.expires) &&
		subtle.ConstantTimeCompare([]byte(flow.state), []byte(query.Get("state"))) == 1
	if valid {
		delete(s.pending, key)
	}
	s.authMu.Unlock()
	if !valid {
		s.renderLogin(w, r, "/", "This sign-in request is invalid or expired. Please try again.", http.StatusForbidden)
		return
	}
	http.SetCookie(w, s.cookie(r, cookieName, "", -time.Second))
	if query.Has("error") || query.Get("code") == "" {
		s.renderLogin(w, r, flow.next, "Sign-in was cancelled or declined.", http.StatusBadRequest)
		return
	}
	if !s.allowLogin() {
		loginRateLimited(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	id, err := p.accountID(ctx, s.identityClient, query.Get("code"), flow.verifier)
	if err != nil {
		// Neither provider errors nor request URLs belong in logs or responses.
		s.renderLogin(w, r, flow.next, "Could not verify your account. Try again or use your password.", http.StatusBadGateway)
		return
	}
	if !p.allowed[id] {
		message := fmt.Sprintf("This account does not have dashboard access. Give your administrator your %s account ID (%s).", p.Label, id)
		s.renderLogin(w, r, flow.next, message, http.StatusForbidden)
		return
	}
	if !s.startSession(w, r, p.Name+":"+id) {
		http.Error(w, "too many active sessions; try again later", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, s.cookie(r, "luminate_login_csrf", "", -time.Second))
	http.Redirect(w, r, flow.next, http.StatusSeeOther)
}

// Use only the access token obtained by this server for this authorization
// code. Resolve identity directly at the provider, then discard the token.
func (p identityProvider) accountID(ctx context.Context, client *http.Client, code, verifier string) (string, error) {
	form := url.Values{
		"client_id": {p.clientID}, "client_secret": {p.secret}, "code": {code},
		"redirect_uri": {p.callback}, "grant_type": {"authorization_code"}, "code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Error       string `json:"error"`
	}
	if err := identityJSON(client, req, &token); err != nil {
		return "", err
	}
	if token.Error != "" || token.AccessToken == "" || !strings.EqualFold(token.TokenType, "bearer") {
		return "", errors.New("invalid access token response")
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, p.userURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	var user struct {
		ID       int64  `json:"id"`
		Subject  string `json:"sub"`
		Verified bool   `json:"email_verified"`
	}
	if err := identityJSON(client, req, &user); err != nil {
		return "", err
	}
	id := user.Subject
	if p.Name == "github" {
		id = strconv.FormatInt(user.ID, 10)
	} else if !user.Verified {
		return "", errors.New("unverified Google account")
	}
	if !p.validID(id) {
		return "", errors.New("invalid account ID")
	}
	return id, nil
}

func identityJSON(client *http.Client, req *http.Request, dst any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("identity provider request failed")
	}
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return errors.New("invalid identity response")
	}
	return json.Unmarshal(body, dst)
}
