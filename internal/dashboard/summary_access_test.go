package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"luminate/internal/store"
)

func TestSummaryAccessAndDataBoundary(t *testing.T) {
	dir := t.TempDir()
	writeFindingsForTest(t, dir, []store.Finding{{
		ID: "example", RuleName: "sample rule", Snippet: "private evidence", Severity: "high",
	}})
	s := authTestServer()
	s.opts.Stores = []StoreRef{{Name: "example", Path: dir}}
	handler := s.handler()
	const path = "/api/summary"

	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Proxy-Authorization", "Bearer example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("gateway credentials alone got %d, cache policy %q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	session := signIn(t, handler)
	rec = authRequest(handler, http.MethodGet, path, nil, session)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("summary response = %d, headers %v", rec.Code, rec.Header())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("private evidence")) || bytes.Contains(rec.Body.Bytes(), []byte("sample rule")) {
		t.Fatal("summary exposed individual finding data")
	}
	var summary Stats
	decoder := json.NewDecoder(rec.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&summary); err != nil || summary.TotalFindings != 1 {
		t.Fatalf("expected aggregate statistics for one finding, got %+v, error %v", summary, err)
	}
	if got := authRequest(handler, http.MethodPost, path, nil, session).Code; got != http.StatusMethodNotAllowed {
		t.Fatalf("authenticated POST returned %d, want 405", got)
	}
}
