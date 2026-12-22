package dashboard

import (
	"errors"
	"net/http"
	"strings"

	"luminate/internal/store"
)

func (opts Options) tokenOwners() map[string]bool {
	allowed := map[string]bool{"local:" + opts.Username: true}
	for _, provider := range opts.providers {
		for id := range provider.allowed {
			allowed[provider.Name+":"+id] = true
		}
	}
	return allowed
}

func (s *server) handleTokens(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	tokens := s.opts.Tokens
	if tokens == nil {
		http.Error(w, "gateway token store unavailable", http.StatusServiceUnavailable)
		return
	}
	// Management requires a browser session. Never accept an owner supplied
	// in a form, a query parameter or a gateway credential.
	user := currentUser(r)
	if user.actor == "" || s.sessionActor(r) != user.actor {
		http.Error(w, "sign in through the dashboard to manage tokens", http.StatusForbidden)
		return
	}
	owner := user.actor
	if user.admin {
		owner = "local:" + user.actor
	}
	data := pageData{Title: "Tokens", Active: "tokens", TokenOwner: owner}
	var err error
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !s.validCSRF(r) {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		switch r.PostForm.Get("action") {
		case "create":
			name := strings.TrimSpace(r.PostForm.Get("name"))
			if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n\x00") {
				http.Error(w, "enter a token name of 1 to 64 bytes", http.StatusBadRequest)
				return
			}
			data.NewToken, err = tokens.Issue(owner, name)
			if errors.Is(err, store.ErrTokenLimit) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		case "revoke":
			id := r.PostForm.Get("id")
			if user.admin {
				err = tokens.RevokeAsAdmin(id)
			} else {
				err = tokens.Revoke(owner, id)
			}
			if err == nil {
				http.Redirect(w, r, "/tokens", http.StatusSeeOther)
				return
			}
		default:
			http.Error(w, "unknown token action", http.StatusBadRequest)
			return
		}
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	if err == nil {
		if user.admin && r.Method == http.MethodGet {
			data.TokenFilter = r.URL.Query().Get("user")
		}
		switch {
		case data.TokenFilter != "":
			data.Tokens, err = tokens.List(data.TokenFilter)
		case user.admin:
			data.Tokens, err = tokens.ListAll()
		default:
			data.Tokens, err = tokens.List(owner)
		}
	}
	if err != nil {
		http.Error(w, "gateway token store unavailable", http.StatusServiceUnavailable)
		return
	}
	data.Snap = s.snapshotFor(user)
	s.render(w, r, "tokens", data)
}
