package dashboard

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	sessionLifetime = 8 * time.Hour
	loginLifetime   = 15 * time.Minute
	maxSessions     = 1024
	loginBurst      = 10
	loginRefill     = 6 * time.Second
)

type authenticatedUserKey struct{}

// Only the configured password account can be an administrator. Its name
// cannot contain the colon used to namespace provider identities.
type dashboardUser struct {
	actor string
	admin bool
}

func currentUser(r *http.Request) dashboardUser {
	user, _ := r.Context().Value(authenticatedUserKey{}).(dashboardUser)
	return user
}

func adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !currentUser(r).admin {
			http.Error(w, "administrator access required", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

type loginSession struct {
	actor   string
	expires time.Time
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	// Browsers fetch this while displaying the login form. Never redirect that
	// background request into the login flow or issue authentication cookies.
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/login", s.handleLogin)
	for _, provider := range s.opts.providers {
		mux.HandleFunc("GET "+provider.path(), func(w http.ResponseWriter, r *http.Request) {
			s.beginIdentityLogin(w, r, provider)
		})
		mux.HandleFunc("GET "+provider.path()+"/callback", func(w http.ResponseWriter, r *http.Request) {
			s.completeIdentityLogin(w, r, provider)
		})
	}
	protected := http.NewServeMux()
	protected.HandleFunc("/logout", s.handleLogout)
	protected.Handle("/", s.routes())
	mux.Handle("/", s.auth(protected))
	return securityHeaders(http.MaxBytesHandler(http.NewCrossOriginProtection().Handler(mux), maxDashboardRequestBody))
}

func (s *server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.opts.Username == "" || s.opts.Password == "" {
			http.Error(w, "dashboard credentials are not configured", http.StatusServiceUnavailable)
			return
		}
		actor := s.sessionActor(r)
		// Keep explicit Basic Auth available for scripts and the summary API.
		// Browsers use the login form and never receive a Basic Auth challenge.
		if actor == "" && r.Header.Get("Authorization") != "" {
			if !s.allowLogin() {
				loginRateLimited(w)
				return
			}
			user, password, ok := r.BasicAuth()
			if ok && s.validCredentials(user, password) {
				actor = s.opts.Username
			}
		}
		if actor == "" {
			if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
				http.Error(w, "authentication required", http.StatusUnauthorized)
			} else {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(loginReturnTo(r.URL.RequestURI())), http.StatusSeeOther)
			}
			return
		}
		user := dashboardUser{actor: actor, admin: actor == s.opts.Username && !strings.Contains(actor, ":")}
		if !user.admin && !strings.HasPrefix(actor, "github:") && !strings.HasPrefix(actor, "google:") {
			http.Error(w, "unrecognized account", http.StatusForbidden)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), authenticatedUserKey{}, user))
		next.ServeHTTP(w, r)
	})
}

func (s *server) validCredentials(user, password string) bool {
	if s.opts.Username == "" || s.opts.Password == "" {
		return false
	}
	// Hash first to compare fixed-length values, including when lengths differ.
	gotUser, wantUser := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(s.opts.Username))
	gotPass, wantPass := sha256.Sum256([]byte(password)), sha256.Sum256([]byte(s.opts.Password))
	return subtle.ConstantTimeCompare(gotUser[:], wantUser[:])&subtle.ConstantTimeCompare(gotPass[:], wantPass[:]) == 1
}

func (s *server) cookie(r *http.Request, name, value string, lifetime time.Duration) *http.Cookie {
	secure := s.opts.CookieSecure || r.TLS != nil
	if secure {
		name = "__Host-" + name
	}
	c := &http.Cookie{
		Name: name, Value: value, Path: "/", HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteLaxMode,
		MaxAge: int(lifetime.Seconds()), Expires: time.Now().Add(lifetime),
	}
	if lifetime < 0 {
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0)
	}
	return c
}

func (s *server) requestCookie(r *http.Request, name string) string {
	c, err := r.Cookie(s.cookie(r, name, "", 0).Name)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *server) sessionActor(r *http.Request) string {
	token := s.requestCookie(r, "luminate_session")
	if token == "" {
		return ""
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	session, ok := s.sessions[token]
	if !ok || !time.Now().Before(session.expires) {
		delete(s.sessions, token)
		return ""
	}
	return session.actor
}

func (s *server) startSession(w http.ResponseWriter, r *http.Request, actor string) bool {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	now := time.Now()
	for token, session := range s.sessions {
		if !now.Before(session.expires) {
			delete(s.sessions, token)
		}
	}
	delete(s.sessions, s.requestCookie(r, "luminate_session"))
	if len(s.sessions) >= maxSessions {
		return false
	}
	token := newToken() + newToken()
	s.sessions[token] = loginSession{actor: actor, expires: now.Add(sessionLifetime)}
	http.SetCookie(w, s.cookie(r, "luminate_session", token, sessionLifetime))
	return true
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.opts.Username == "" || s.opts.Password == "" {
		http.Error(w, "dashboard credentials are not configured", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		next := loginReturnTo(r.URL.Query().Get("next"))
		if s.sessionActor(r) != "" {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		s.renderLogin(w, r, next, "", http.StatusOK)
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid login form", http.StatusBadRequest)
			return
		}
		if !s.validLoginCSRF(r) {
			s.renderLogin(w, r, loginReturnTo(r.PostForm.Get("next")), "Your sign-in form expired. Please sign in again.", http.StatusForbidden)
			return
		}
		if !s.allowLogin() {
			w.Header().Set("Retry-After", "6")
			s.renderLogin(w, r, loginReturnTo(r.PostForm.Get("next")), "Too many sign-in attempts. Please wait a moment and try again.", http.StatusTooManyRequests)
			return
		}
		next := loginReturnTo(r.PostForm.Get("next"))
		if !s.validCredentials(r.PostForm.Get("username"), r.PostForm.Get("password")) {
			s.renderLogin(w, r, next, "Invalid username or password.", http.StatusUnauthorized)
			return
		}
		if !s.startSession(w, r, s.opts.Username) {
			http.Error(w, "too many active sessions; try again later", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, s.cookie(r, "luminate_login_csrf", "", -time.Second))
		http.Redirect(w, r, next, http.StatusSeeOther)
	default:
		methodNotAllowed(w, "GET, POST")
	}
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.validCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	s.authMu.Lock()
	delete(s.sessions, s.requestCookie(r, "luminate_session"))
	s.authMu.Unlock()
	http.SetCookie(w, s.cookie(r, "luminate_session", "", -time.Second))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *server) renderLogin(w http.ResponseWriter, r *http.Request, next, message string, status int) {
	// A signed, expiring double-submit token protects login itself without
	// allocating server-side sessions for unauthenticated visitors.
	// Reuse a valid browser challenge so opening another sign-in page does not
	// invalidate an existing form. Expiry remains enforced by the signed token.
	token := s.requestCookie(r, "luminate_login_csrf")
	fresh := !s.validLoginToken(token)
	if fresh {
		payload := strconv.FormatInt(time.Now().Add(loginLifetime).Unix(), 10) + "." + newToken()
		token = payload + "." + s.signLoginToken(payload)
	}
	var output bytes.Buffer
	if err := s.tpl.ExecuteTemplate(&output, "login", struct {
		CSRFToken, Next, Error string
		Providers              []identityProvider
	}{token, next, message, s.opts.providers}); err != nil {
		http.Error(w, "login rendering failed", http.StatusInternalServerError)
		return
	}
	if fresh {
		http.SetCookie(w, s.cookie(r, "luminate_login_csrf", token, loginLifetime))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(output.Bytes())
}

func (s *server) signLoginToken(payload string) string {
	return s.csrfMAC("login", payload)
}

// Bind authenticated forms to the browser session. Basic Auth clients have
// no session cookie and use a separate, server-local token.
func (s *server) formToken(session string) string {
	return s.csrfMAC("form", session)
}

func (s *server) csrfMAC(purpose, payload string) string {
	mac := hmac.New(sha256.New, []byte(s.csrfKey))
	_, _ = mac.Write([]byte(purpose + "\x00"))
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *server) validLoginCSRF(r *http.Request) bool {
	token := r.PostForm.Get("csrf")
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.requestCookie(r, "luminate_login_csrf"))) == 1 && s.validLoginToken(token)
}

func (s *server) validLoginToken(token string) bool {
	if token == "" || len(token) > 256 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	expires, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() >= expires {
		return false
	}
	return hmac.Equal([]byte(parts[2]), []byte(s.signLoginToken(parts[0]+"."+parts[1])))
}

func loginReturnTo(raw string) string {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") {
		return "/"
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n") || u.Path == "/login" || strings.HasPrefix(u.Path, "/login/") || u.Path == "/logout" {
		return "/"
	}
	return u.RequestURI()
}

func (s *server) allowLogin() bool {
	// Limit sign-in attempts across all methods and clients. This also
	// works behind nginx without trusting spoofable client-IP headers.
	s.authMu.Lock()
	defer s.authMu.Unlock()
	now := time.Now()
	s.attempts = min(loginBurst, s.attempts+now.Sub(s.refilled).Seconds()/loginRefill.Seconds())
	s.refilled = now
	if s.attempts < 1 {
		return false
	}
	s.attempts--
	return true
}

func loginRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "6")
	http.Error(w, "too many sign-in attempts; try again shortly", http.StatusTooManyRequests)
}
