package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"luminate/internal/store"
)

func BenchmarkDashboardNavigation(b *testing.B) {
	dir := b.TempDir()
	file, err := os.Create(filepath.Join(dir, "traffic.jsonl"))
	if err != nil {
		b.Fatal(err)
	}
	preview := `{"messages":[{"role":"user","content":"` + strings.Repeat("Review the following source code. ", 1900) + `"}]}`
	for i := range 64 {
		req := store.Request{ID: fmt.Sprint(i), SessionID: fmt.Sprint(i / 4), Format: "json", DataPreview: preview, Direction: "request", CreatedAt: "2026-01-01T12:00:00Z"}
		if err := json.NewEncoder(file).Encode(map[string]any{"version": 1, "request": req}); err != nil {
			b.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		b.Fatal(err)
	}
	srv := newServer(Options{Stores: []StoreRef{{Name: "test", Path: dir}}})
	h := srv.adminRoutesForTest()
	if len(srv.snapshot().Requests) != 64 {
		b.Fatal("missing requests")
	}
	for b.Loop() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/requests?q=source", nil))
		if w.Code != 200 {
			b.Fatal(w.Code)
		}
	}
}
