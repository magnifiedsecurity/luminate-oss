package dashboard

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestRenderedThemeScriptMatchesCSP(t *testing.T) {
	server := newServer(Options{})
	for _, target := range []string{"/", "/findings", "/requests", "/rules"} {
		t.Run(target, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			securityHeaders(server.adminRoutesForTest()).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			scripts := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(recorder.Body.String(), -1)
			if len(scripts) != 1 {
				t.Fatalf("inline scripts = %d, want one theme initializer", len(scripts))
			}
			digest := sha256.Sum256([]byte(scripts[0][1]))
			expected := "'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'"
			var scriptPolicy string
			for _, directive := range strings.Split(recorder.Header().Get("Content-Security-Policy"), ";") {
				if strings.HasPrefix(strings.TrimSpace(directive), "script-src ") {
					scriptPolicy = directive
				}
			}
			if !strings.Contains(scriptPolicy, expected) || strings.Contains(scriptPolicy, "'unsafe-inline'") {
				t.Fatalf("theme initializer is not safely allow-listed: %s", scriptPolicy)
			}
		})
	}
}

func TestDashboardScriptVersionMatchesServedContent(t *testing.T) {
	server := newServer(Options{})
	asset := httptest.NewRecorder()
	server.adminRoutesForTest().ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/assets/dashboard.js", nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("asset status = %d, want 200", asset.Code)
	}
	digest := sha256.Sum256(asset.Body.Bytes())
	expectedVersion := fmt.Sprintf("%x", digest)[:12]
	if dashboardScriptVersion != expectedVersion {
		t.Fatalf("asset version = %q, want %q", dashboardScriptVersion, expectedVersion)
	}
	page := httptest.NewRecorder()
	server.adminRoutesForTest().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/findings", nil))
	expectedURL := `/assets/dashboard.js?v=` + expectedVersion
	if !strings.Contains(page.Body.String(), expectedURL) {
		t.Fatalf("page does not reference versioned script: %s", expectedURL)
	}
}
