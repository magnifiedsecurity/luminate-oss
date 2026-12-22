package proxy

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// ProviderGateway routes one public listener to multiple configured upstreams.
// The first URL path segment selects the provider and is stripped before the
// request reaches that provider's reverse proxy.
type ProviderGateway struct {
	handlers        map[string]http.Handler
	providers       []string
	defaultProvider string
}

func NewProviderGateway(handlers map[string]http.Handler) (*ProviderGateway, error) {
	return NewProviderGatewayWithDefault(handlers, "")
}

func NewProviderGatewayWithDefault(handlers map[string]http.Handler, defaultProvider string) (*ProviderGateway, error) {
	if len(handlers) == 0 {
		return nil, fmt.Errorf("at least one provider route is required")
	}
	g := &ProviderGateway{handlers: make(map[string]http.Handler, len(handlers))}
	for raw, handler := range handlers {
		name, err := normalizeProviderName(raw)
		if err != nil {
			return nil, err
		}
		if handler == nil {
			return nil, fmt.Errorf("provider %q has no handler", name)
		}
		if _, exists := g.handlers[name]; exists {
			return nil, fmt.Errorf("duplicate provider route %q", name)
		}
		g.handlers[name] = handler
		g.providers = append(g.providers, name)
	}
	if defaultProvider != "" {
		name, err := normalizeProviderName(defaultProvider)
		if err != nil {
			return nil, err
		}
		if _, ok := g.handlers[name]; !ok {
			return nil, fmt.Errorf("default provider %q is not configured", name)
		}
		g.defaultProvider = name
	}
	sort.Strings(g.providers)
	return g, nil
}

func (g *ProviderGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	provider, strippedPath, ok := splitProviderPath(r.URL.Path)
	if !ok {
		if g.defaultProvider == "" {
			writeError(w, http.StatusNotFound, "provider path prefix required")
			return
		}
		g.serveDefault(w, r)
		return
	}
	handler, ok := g.handlers[provider]
	if !ok {
		if g.defaultProvider == "" {
			writeError(w, http.StatusNotFound, "unknown provider")
			return
		}
		g.serveDefault(w, r)
		return
	}

	req := r.Clone(r.Context())
	u := *r.URL
	u.Path = strippedPath
	u.RawPath = ""
	req.URL = &u
	handler.ServeHTTP(w, req)
}

func (g *ProviderGateway) serveDefault(w http.ResponseWriter, r *http.Request) {
	handler, ok := g.handlers[g.defaultProvider]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown provider")
		return
	}
	handler.ServeHTTP(w, r)
}

func (g *ProviderGateway) Providers() []string {
	out := make([]string, len(g.providers))
	copy(out, g.providers)
	return out
}

func splitProviderPath(path string) (provider, strippedPath string, ok bool) {
	if path == "" || !strings.HasPrefix(path, "/") {
		return "", "", false
	}
	trimmed := strings.TrimPrefix(path, "/")
	if trimmed == "" {
		return "", "", false
	}
	first, rest, hasRest := strings.Cut(trimmed, "/")
	name, err := normalizeProviderName(first)
	if err != nil {
		return "", "", false
	}
	if !hasRest || rest == "" {
		return name, "/", true
	}
	return name, "/" + rest, true
}
