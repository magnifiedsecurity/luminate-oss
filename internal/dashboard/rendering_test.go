package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"luminate/internal/store"
)

func TestFindingsUsesStaticCellHighlights(t *testing.T) {
	server := newServer(Options{})
	recorder := httptest.NewRecorder()
	server.adminRoutesForTest().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/findings", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	body := recorder.Body.String()
	for _, rule := range []string{
		`.findings-table { border-collapse: separate; border-spacing: 0; }`,
		`.findings-table th { background: color-mix(in srgb, var(--text) 3.5%, var(--panel)); }`,
		`.findings-table tbody tr { transition: none; }`,
		`.findings-table tbody tr:hover { background: transparent; }`,
		`.findings-table tbody tr:hover > td { background: color-mix(in srgb, var(--text) 4.5%, var(--panel)); }`,
		`.findings-table button { transition: none; }`,
		`.findings-table button:hover { filter: none; border-color: currentColor; }`,
	} {
		if !strings.Contains(body, rule) {
			t.Fatalf("missing findings repaint protection: %s", rule)
		}
	}
}

func TestFindingsRendersWithoutLoadingGate(t *testing.T) {
	directory := t.TempDir()
	writeFindingsForTest(t, directory, []store.Finding{{ID: "rendering-test", RuleName: "example_rule"}})
	server := newServer(Options{Stores: []StoreRef{{Name: "test", Path: directory}}})
	for _, testCase := range []struct {
		name, target, content string
	}{
		{"populated", "/findings", `<table class="data-table findings-table">`},
		{"empty", "/findings?q=no-match", "No matching findings."},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			server.adminRoutesForTest().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, testCase.target, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			body := recorder.Body.String()
			if !strings.Contains(body, testCase.content) {
				t.Fatalf("missing findings content: %s", testCase.content)
			}
			for _, removed := range []string{"findings-loading", "findings-ready", "findings-content"} {
				if strings.Contains(body, removed) {
					t.Fatalf("findings still uses the loading gate: %s", removed)
				}
			}
		})
	}
}

func TestEvidencePreviewUsesOrdinaryBlockClipping(t *testing.T) {
	directory := t.TempDir()
	snippet := `Visible evidence <script>not executable</script>`
	writeFindingsForTest(t, directory, []store.Finding{{ID: "evidence-test", RuleName: "example_rule", Snippet: snippet}})
	server := newServer(Options{Stores: []StoreRef{{Name: "test", Path: directory}}})
	recorder := httptest.NewRecorder()
	server.adminRoutesForTest().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/findings", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	body := recorder.Body.String()
	for _, expected := range []string{
		`.evidence-preview, .session-preview { overflow: hidden; color: var(--text); line-height: 1.55; overflow-wrap: anywhere; }`,
		`.evidence-preview { display: block; max-height: 4.65em; font-size: 13px; }`,
		`.session-preview { display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 3; }`,
		`<a class="evidence-preview" href="/findings/evidence-test?return_to=%2Ffindings">Visible evidence &lt;script&gt;not executable&lt;/script&gt;</a>`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("missing evidence rendering behavior: %s", expected)
		}
	}
}
