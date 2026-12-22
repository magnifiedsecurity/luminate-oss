package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSeedBuiltinRulesPreservesDashboardConfiguredBuiltinFields(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := st.SeedBuiltinRules([]Rule{{
		Name:        "pii_email",
		Pattern:     `email-v1`,
		Severity:    "warn",
		Action:      "redact",
		Description: "email v1",
	}}); err != nil {
		t.Fatalf("SeedBuiltinRules(redact) error = %v", err)
	}
	st.rules[0].Enabled = false
	st.rules[0].Pattern = `custom-email`
	st.rules[0].Severity = "critical"
	st.rules[0].Description = "custom email detector"
	if err := st.SeedBuiltinRules([]Rule{{
		Name:        "pii_email",
		Pattern:     `email-v2`,
		Severity:    "warn",
		Action:      "log",
		Description: "email v2",
	}}); err != nil {
		t.Fatalf("SeedBuiltinRules(log) error = %v", err)
	}

	if len(st.rules) != 1 {
		t.Fatalf("len(rules) = %d, want 1", len(st.rules))
	}
	got := st.rules[0]
	if got.Enabled {
		t.Fatalf("Enabled = true, want preserved disabled")
	}
	if got.Action != "redact" {
		t.Fatalf("Action = %q, want preserved redact", got.Action)
	}
	if got.Pattern != "custom-email" {
		t.Fatalf("Pattern = %q, want custom-email", got.Pattern)
	}
	if got.Severity != "critical" {
		t.Fatalf("Severity = %q, want critical", got.Severity)
	}
	if got.Description != "custom email detector" {
		t.Fatalf("Description = %q, want custom email detector", got.Description)
	}
}

func TestSeedBuiltinRulesPreservesBlockAction(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := st.SeedBuiltinRules([]Rule{{
		Name:     "pii_email",
		Pattern:  `email-v1`,
		Severity: "warn",
		Action:   "block",
	}}); err != nil {
		t.Fatalf("SeedBuiltinRules(block) error = %v", err)
	}
	if err := st.SeedBuiltinRules([]Rule{{
		Name:     "pii_email",
		Pattern:  `email-v2`,
		Severity: "warn",
		Action:   "log",
	}}); err != nil {
		t.Fatalf("SeedBuiltinRules(log) error = %v", err)
	}

	rules, err := st.EnabledRules()
	if err != nil {
		t.Fatalf("EnabledRules() error = %v", err)
	}
	if rules[0].Action != "block" {
		t.Fatalf("Action = %q, want block", rules[0].Action)
	}
}

func TestSeedBuiltinRulesPrunesRemovedBuiltinsAndKeepsCustomRules(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := st.SeedBuiltinRules([]Rule{
		{Name: "keep", Pattern: "keep", Action: "log"},
		{Name: "remove", Pattern: "remove", Action: "log"},
	}); err != nil {
		t.Fatalf("SeedBuiltinRules(initial) error = %v", err)
	}
	st.rules = append(st.rules, Rule{ID: "custom", Name: "custom", Pattern: "custom", Enabled: true})

	if err := st.SeedBuiltinRules([]Rule{{Name: "keep", Pattern: "updated", Action: "log"}}); err != nil {
		t.Fatalf("SeedBuiltinRules(updated) error = %v", err)
	}
	rules, err := st.EnabledRules()
	if err != nil {
		t.Fatalf("EnabledRules() error = %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("len(rules) = %d, want kept builtin and custom rule", len(rules))
	}
	for _, rule := range rules {
		if rule.Name == "remove" {
			t.Fatal("removed builtin was not pruned")
		}
	}
}

func TestNewRejectsCorruptTrafficFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("{"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := New(dir); err == nil {
		t.Fatal("New() error = nil, want corrupt findings error")
	}
}

func TestClearTrafficPreservesRules(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := st.SeedBuiltinRules([]Rule{{Name: "rule", Pattern: "secret", Action: "log"}}); err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}
	if err := st.AddFindingsAndRequest(
		[]Finding{{RuleName: "rule", Fingerprint: "one"}},
		Request{Source: "test", FindingCount: 1},
	); err != nil {
		t.Fatalf("AddFindingsAndRequest() error = %v", err)
	}
	if err := st.ClearTraffic(); err != nil {
		t.Fatalf("ClearTraffic() error = %v", err)
	}
	findings, err := st.GetFindings(FindingFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetFindings() error = %v", err)
	}
	requests, err := st.GetRequests(RequestFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetRequests() error = %v", err)
	}
	rules, err := st.EnabledRules()
	if err != nil {
		t.Fatalf("EnabledRules() error = %v", err)
	}
	if len(findings) != 0 || len(requests) != 0 || len(rules) != 1 {
		t.Fatalf("after clear: findings=%d requests=%d rules=%d", len(findings), len(requests), len(rules))
	}
}

func TestClearTrafficFilesRecoversCorruptTrafficFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("{"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := ClearTrafficFiles(dir); err != nil {
		t.Fatalf("ClearTrafficFiles() error = %v", err)
	}
	if _, err := New(dir); err != nil {
		t.Fatalf("New() after clear error = %v", err)
	}
}

func TestRepeatedFingerprintRemainsAttachedToEachRequest(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	for _, source := range []string{"first", "second"} {
		if err := st.AddFindingsAndRequest(
			[]Finding{{RuleName: "rule", Fingerprint: "same"}},
			Request{Source: source, FindingCount: 1},
		); err != nil {
			t.Fatalf("AddFindingsAndRequest(%s) error = %v", source, err)
		}
	}
	findings, err := st.GetFindings(FindingFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetFindings() error = %v", err)
	}
	requests, err := st.GetRequests(RequestFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetRequests() error = %v", err)
	}
	if len(findings) != 2 || len(requests) != 2 {
		t.Fatalf("findings=%d requests=%d, want two occurrences and requests", len(findings), len(requests))
	}
	if findings[0].RequestID == findings[1].RequestID {
		t.Fatalf("finding occurrences share RequestID %q", findings[0].RequestID)
	}
	if requests[0].StoredFindingCount != 1 || requests[1].StoredFindingCount != 1 {
		t.Fatalf("stored counts = %d, %d", requests[0].StoredFindingCount, requests[1].StoredFindingCount)
	}
}
