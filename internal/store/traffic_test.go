package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestTrafficJournalMigratesLegacyAndRecoversTail(t *testing.T) {
	dir := t.TempDir()
	legacy := map[string]any{
		"requests.json": []Request{{ID: "new"}, {ID: "old"}},
		"findings.json": []Finding{{ID: "finding", RequestID: "old"}},
	}
	for name, value := range legacy {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	storage, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	findings, requests, err := LoadTraffic(dir)
	if err != nil || len(findings) != 1 || len(requests) != 2 || requests[0].Sequence != 2 || findings[0].RequestID != "old" {
		t.Fatalf("migrated traffic = %v, %v, %v", findings, requests, err)
	}
	for name := range legacy {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("legacy file remains: %s, %v", name, err)
		}
	}
	journalPath := filepath.Join(dir, "traffic.jsonl")
	file, err := os.OpenFile(journalPath, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"version":1,"request":`); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	_, requests, err = LoadTraffic(dir)
	if err != nil || len(requests) != 2 {
		t.Fatalf("partial append visible: %v, %v", requests, err)
	}
	recovered, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.journalBytes != storage.journalBytes {
		t.Fatalf("recovery offset = %d, want %d", recovered.journalBytes, storage.journalBytes)
	}
	if err := recovered.AddFindingsAndRequest(nil, Request{Source: "after recovery"}); err != nil {
		t.Fatal(err)
	}
	_, requests, err = LoadTraffic(dir)
	if err != nil || len(requests) != 3 || requests[0].Sequence != 3 {
		t.Fatalf("append after recovery = %v, %v", requests, err)
	}
}

func TestTrafficJournalSnapshotsAreConsistentDuringAppendAndCompaction(t *testing.T) {
	storage, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		for iteration := 0; iteration < 50; iteration++ {
			storage.mu.Lock()
			storage.compactionDrops = 128
			storage.mu.Unlock()
			if err := storage.AddFindingsAndRequest([]Finding{{RuleName: "test"}}, Request{FindingCount: 1}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for iteration := 0; iteration < 100; iteration++ {
		findings, requests, err := LoadTraffic(storage.dir)
		if err != nil {
			t.Error(err)
			break
		}
		if len(findings) != len(requests) {
			t.Errorf("inconsistent snapshot: %d findings, %d requests", len(findings), len(requests))
			break
		}
		for index := range requests {
			if findings[index].RequestID != requests[index].ID {
				t.Error("finding linked to a different transaction")
			}
		}
	}
	workers.Wait()
}

func TestTrafficJournalAppendDoesNotRewriteHistory(t *testing.T) {
	storage, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.AddFindingsAndRequest(nil, Request{Source: "first"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(storage.dir, "traffic.jsonl")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.AddFindingsAndRequest(nil, Request{Source: "second"}); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || after.Size() <= before.Size() {
		t.Fatal("append rewrote or did not extend journal")
	}
	if after.Mode().Perm() != 0600 {
		t.Fatalf("journal permissions = %o", after.Mode().Perm())
	}
}

func TestTrafficRetentionBoundsWholeInspections(t *testing.T) {
	tests := []struct {
		name    string
		entries []trafficEntry
		want    int
	}{
		{"bytes", []trafficEntry{{bytes: 1}, {bytes: maxTrafficBytes}}, 1},
		{"findings", []trafficEntry{{Findings: make([]Finding, 1)}, {Findings: make([]Finding, maxFindings)}}, 1},
		{"requests", make([]trafficEntry, maxRequests+1), maxRequests},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var window trafficWindow
			for _, entry := range testCase.entries {
				window.push(entry)
			}
			if retained := window.entries; len(retained) != testCase.want {
				t.Fatalf("retained %d entries, want %d", len(retained), testCase.want)
			}
		})
	}
}

func TestTrafficJournalWriteFailureLeavesMemoryUnchanged(t *testing.T) {
	storage, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.AddFindingsAndRequest(nil, Request{Source: "committed"}); err != nil {
		t.Fatal(err)
	}
	storage.dir = filepath.Join(storage.dir, "nonexistent")
	if err := storage.AddFindingsAndRequest([]Finding{{RuleName: "test"}}, Request{Source: "failed"}); err == nil {
		t.Fatal("expected persistence error")
	}
	requests, _ := storage.GetRequests(RequestFilter{})
	findings, _ := storage.GetFindings(FindingFilter{})
	if len(storage.entries) != 1 || len(requests) != 1 || len(findings) != 0 || requests[0].Source != "committed" {
		t.Fatal("failed write changed committed memory")
	}
}

func TestTrafficJournalRejectsCorruptCommittedRecord(t *testing.T) {
	for _, contents := range []string{"{broken}\n", "{\"version\":2}\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "traffic.jsonl"), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(dir); err == nil {
			t.Fatal("corrupt committed journal accepted")
		}
	}
}

func TestEnabledRuleValidationFailsClosed(t *testing.T) {
	for _, pattern := range []string{"(", ""} {
		t.Run(fmt.Sprintf("pattern_%q", pattern), func(t *testing.T) {
			dir := t.TempDir()
			storage, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal([]Rule{{Name: "invalid", Pattern: pattern, Enabled: true}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "rules.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := storage.EnabledRules(); err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Fatalf("runtime validation = %v", err)
			}
			if _, err := New(dir); err == nil {
				t.Fatal("startup accepted invalid active rule")
			}
		})
	}
}

func TestPrivateKeyPatternMigrationPreservesOperatorSettings(t *testing.T) {
	legacy := `-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`
	for _, pattern := range []string{legacy, "custom-private-key"} {
		storage, err := New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		storage.rules = []Rule{{ID: "original", Name: "secret_private_key", Pattern: pattern, Action: "redact", Builtin: true, Enabled: false}}
		if err := storage.SeedBuiltinRules([]Rule{{Name: "secret_private_key", Pattern: "full-private-key", Action: "log"}}); err != nil {
			t.Fatal(err)
		}
		want := pattern
		if pattern == legacy {
			want = "full-private-key"
		}
		actual := storage.rules[0]
		if actual.Pattern != want || actual.Action != "redact" || actual.Enabled || actual.ID != "original" {
			t.Fatalf("migration changed customization: %+v", actual)
		}
	}
}

func TestTrafficJournalCompactionUsesActualEncodedSize(t *testing.T) {
	dir := t.TempDir()
	contents := "{ \"version\" : 1, \"request\": {\"id\":\"legacy\", \"sequence\":1}, \"findings\": [] }\r\n"
	if err := os.WriteFile(filepath.Join(dir, "traffic.jsonl"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	storage, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	storage.compactionDrops = 128
	for iteration := 0; iteration < 2; iteration++ {
		if err := storage.AddFindingsAndRequest(nil, Request{Source: "new"}); err != nil {
			t.Fatal(err)
		}
	}
	_, requests, err := LoadTraffic(dir)
	if err != nil || len(requests) != 3 {
		t.Fatalf("compaction introduced a gap or lost records: %v, %v", requests, err)
	}
}
