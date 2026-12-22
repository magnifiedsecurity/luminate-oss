package dashboard

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func parseRulePath(path string) (provider, id, action string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/rules/"), "/")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "", "", false
	}
	provider, err := url.PathUnescape(parts[0])
	if err != nil {
		return "", "", "", false
	}
	id, err = url.PathUnescape(parts[1])
	if err != nil {
		return "", "", "", false
	}
	if len(parts) == 3 {
		action = parts[2]
	}
	if provider == "" || id == "" {
		return "", "", "", false
	}
	return provider, id, action, true
}

func parseRuleSelection(raw string, allowAll bool) (provider, id string, err error) {
	parts := strings.SplitN(raw, "|", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid rule selection")
	}
	provider = strings.TrimSpace(parts[0])
	id = strings.TrimSpace(parts[1])
	if provider == "" || id == "" || (!allowAll && provider == "all") {
		return "", "", fmt.Errorf("invalid rule selection")
	}
	return provider, id, nil
}

func actorFromRequest(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	if user, ok := r.Context().Value(authenticatedUserKey{}).(string); ok {
		return user
	}
	if user, _, ok := r.BasicAuth(); ok && user != "" {
		return user
	}
	return "unknown"
}

func newToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func parseStores(raw string) ([]StoreRef, error) {
	var refs []StoreRef
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name := ""
		path := part
		if strings.Contains(part, "=") {
			pieces := strings.SplitN(part, "=", 2)
			name = strings.TrimSpace(pieces[0])
			path = strings.TrimSpace(pieces[1])
		}
		if path == "" {
			return nil, fmt.Errorf("empty store path in LUMINATE_UI_STORES")
		}
		if name == "" {
			name = filepath.Base(filepath.Clean(path))
		}
		name = cleanLabel(name)
		if seen[name] {
			return nil, fmt.Errorf("duplicate store name %q in LUMINATE_UI_STORES", name)
		}
		seen[name] = true
		refs = append(refs, StoreRef{Name: name, Path: path})
	}
	if len(refs) == 0 {
		return nil, errors.New("LUMINATE_UI_STORES did not contain any stores")
	}
	return refs, nil
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func displayTime(t time.Time, raw string) string {
	if t.IsZero() {
		return raw
	}
	return t.Local().Format("2006-01-02 15:04:05 MST")
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

func bytesText(n int) string {
	const kb = 1024
	const mb = kb * 1024
	switch {
	case n >= mb:
		return strconv.FormatFloat(float64(n)/float64(mb), 'f', 1, 64) + " MB"
	case n >= kb:
		return strconv.FormatFloat(float64(n)/float64(kb), 'f', 1, 64) + " KB"
	default:
		return strconv.Itoa(n) + " B"
	}
}

func percent(n, max int) int {
	if n <= 0 || max <= 0 {
		return 0
	}
	p := int(float64(n) / float64(max) * 100)
	if p < 2 {
		return 2
	}
	return p
}

func ratioPercent(n, total int) int {
	if n <= 0 || total <= 0 {
		return 0
	}
	return int(float64(n)/float64(total)*100 + 0.5)
}

func className(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "unknown"
	}
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		if r == '_' || r == ' ' {
			return '-'
		}
		return -1
	}, s)
}

func cleanLabel(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "store"
	}
	return s
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' https://magnifiedsecurity.com; style-src 'self' 'unsafe-inline'; script-src 'self' 'sha256-qlpinOq9DCplL7Jp6/gfVEzY5CHqbRMOn6pHfDgLpbg='; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// Keep form POST origins on private HTTP installs, where browsers omit
		// Sec-Fetch-Site and cross-origin protection must check Origin instead.
		// Referrers are still withheld from every external destination.
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
