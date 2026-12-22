package dashboard

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

type userRow struct {
	Account      string
	Provider     string
	Sessions     int
	Findings     int
	LastActivity string
	lastSeen     time.Time
}

// The configured allowlists define the directory. Historical traffic cannot
// grant membership, and users appear even before they have issued a token.
func (snap *Snapshot) buildUsers(providers []identityProvider) {
	byAccount := make(map[string]*userRow)
	for _, provider := range providers {
		for id := range provider.allowed {
			account := provider.Name + ":" + id
			byAccount[account] = &userRow{Account: account, Provider: provider.Label}
		}
	}
	if len(byAccount) == 0 {
		return
	}
	for i := range snap.Sessions {
		session := &snap.Sessions[i]
		if row := byAccount[session.GatewayUser]; row != nil && session.TokenID != "" {
			if row.Sessions == 0 {
				snap.UsersWithTraffic++
			}
			row.Sessions++
			if session.SortTime.After(row.lastSeen) {
				row.lastSeen = session.SortTime
				row.LastActivity = session.DisplayTime
			}
		}
	}
	for i := range snap.Findings {
		f := &snap.Findings[i]
		if row := byAccount[f.GatewayUser]; row != nil && f.TokenID != "" {
			row.Findings++
		}
	}
	for _, row := range byAccount {
		snap.Users = append(snap.Users, *row)
	}
	sort.Slice(snap.Users, func(i, j int) bool {
		a, b := snap.Users[i], snap.Users[j]
		if a.lastSeen.Equal(b.lastSeen) {
			return a.Account < b.Account
		}
		return a.lastSeen.After(b.lastSeen)
	})
}

func (s *server) handleUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	data := pageData{Title: "Users", Active: "users", Snap: snap, Filters: filtersFromQuery(r)}
	query := strings.ToLower(data.Filters.Query)
	for _, row := range snap.Users {
		if query == "" || strings.Contains(strings.ToLower(row.Account), query) {
			data.Users = append(data.Users, row)
		}
	}
	// Token expiry and revocation are independent of the traffic cache.
	if s.opts.Tokens != nil {
		tokens, err := s.opts.Tokens.ListAll()
		if err != nil {
			http.Error(w, "token store unavailable", http.StatusServiceUnavailable)
			return
		}
		data.TokenCounts = make(map[string]int)
		for _, token := range tokens {
			data.TokenCounts[token.GatewayUser]++
		}
	}
	s.render(w, r, "users", data)
}
