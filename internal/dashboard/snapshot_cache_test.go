package dashboard

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"luminate/internal/store"
)

func TestSnapshotTracksStoreChanges(t *testing.T) {
	dir := t.TempDir()
	s := newServer(Options{Stores: []StoreRef{{Name: "test", Path: dir}}})
	if s.snapshot().Stats.TotalFindings != 0 {
		t.Fatal("expected empty store")
	}
	writeFindingsForTest(t, dir, []store.Finding{{ID: "legacy", RuleName: "old"}})
	if s.snapshot().Stats.TotalFindings != 1 {
		t.Fatal("legacy findings missing")
	}
	path := filepath.Join(dir, "traffic.jsonl")
	first := []byte(`{"version":1,"request":{"id":"one"},"findings":[{"id":"finding","request_id":"one"}]}` + "\n")
	if err := os.WriteFile(path, first, 0600); err != nil {
		t.Fatal(err)
	}
	initial := s.snapshot()
	if len(initial.Requests) != 1 || initial.Requests[0].ID != "one" {
		t.Fatal("new journal missing")
	}
	if again := s.snapshot(); &again.Requests[0] != &initial.Requests[0] {
		t.Fatal("unchanged snapshot rebuilt")
	}

	if err := writeJSON(filepath.Join(dir, "finding_reviews.json"), []FindingReview{{FindingID: "finding", Status: "confirmed"}}); err != nil {
		t.Fatal(err)
	}
	if s.snapshot().Findings[0].ReviewStatus != "confirmed" {
		t.Fatal("review missing")
	}
	writeRulesForTest(t, dir, []store.Rule{{Name: "changed"}})
	if len(s.snapshot().RuleRows) != 1 {
		t.Fatal("rule change missing")
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteString(`{"version":1,"request":{"id":"two"}}` + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if s.snapshot().Stats.TotalRequests != 2 {
		t.Fatal("journal append missing")
	}

	if err := os.WriteFile(path+".new", first, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if s.snapshot().Stats.TotalRequests != 1 {
		t.Fatal("journal replacement missing")
	}
	if err := os.WriteFile(path, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if snap := s.snapshot(); len(snap.Errors) == 0 || len(snap.Requests) != 0 {
		t.Fatal("read error returned stale data")
	}
	if err := os.WriteFile(path, first, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if snap := s.snapshot(); len(snap.Errors) != 0 || len(snap.Requests) != 1 {
				t.Error("failed to recover from journal error")
			}
		})
	}
	wg.Wait()
}

func TestCompactPreviewMatchesFullSummary(t *testing.T) {
	for _, text := range []string{"", " one\n two\tthree", "one\u2003two", strings.Repeat("a ", 5000), strings.Repeat("x", 280) + " next", strings.Repeat("z", 64000)} {
		want := truncate(strings.Join(strings.Fields(text), " "), 280)
		if got := compactPreview(text); got != want {
			t.Errorf("summary %q, want %q", got, want)
		}
	}
}
