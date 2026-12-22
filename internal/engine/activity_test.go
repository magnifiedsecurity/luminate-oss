package engine

import (
	"testing"

	"luminate/internal/rules"
	"luminate/internal/store"
)

// TestActivityFieldsAttachToFindingInsideTaggedToolCall verifies that a
// dangerous command matched inside a "[luminate path=... kind=tool_use
// name=...]"-tagged tool call argument carries that activity context on both
// the returned Match and the persisted Finding.
func TestActivityFieldsAttachToFindingInsideTaggedToolCall(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
		t.Fatal(err)
	}
	eng := New(st)

	data := "[luminate path=$.content[1].input.command role=assistant kind=tool_use name=bash]\ncommand = rm -rf /\n"
	result, err := eng.InspectWithOptions(data, "proxy:req:/v1/test", InspectOptions{Activities: []ActivitySpan{{Start: 0, End: len(data), Path: "$.content[1].input.command", Role: "assistant", Kind: "tool_use", Tool: "bash"}}})
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}

	var match *Match
	for i := range result.Matches {
		if result.Matches[i].RuleName == "cmd_rm_rf_destructive" {
			match = &result.Matches[i]
		}
	}
	if match == nil {
		t.Fatalf("cmd_rm_rf_destructive did not fire; matches=%+v", result.Matches)
	}
	if match.ActivityKind != "tool_use" || match.ActivityTool != "bash" || match.ActivityPath != "$.content[1].input.command" {
		t.Fatalf("Match activity fields = kind=%q tool=%q path=%q; want kind=tool_use tool=bash path=$.content[1].input.command",
			match.ActivityKind, match.ActivityTool, match.ActivityPath)
	}

	findings, err := st.GetFindings(store.FindingFilter{RuleName: "cmd_rm_rf_destructive"})
	if err != nil {
		t.Fatalf("GetFindings() error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("GetFindings() returned %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.ActivityKind != "tool_use" || f.ActivityTool != "bash" || f.ActivityPath != "$.content[1].input.command" || f.ActivityRole != "assistant" {
		t.Fatalf("stored Finding activity fields = kind=%q tool=%q path=%q role=%q; want kind=tool_use tool=bash path=$.content[1].input.command role=assistant",
			f.ActivityKind, f.ActivityTool, f.ActivityPath, f.ActivityRole)
	}
}

// TestActivityFieldsEmptyWithoutTags verifies a bare, untagged Inspect call
// (no "[luminate path=...]" provenance in the scanned text) still returns
// findings, with every Activity field left empty and no panic.
func TestActivityFieldsEmptyWithoutTags(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
		t.Fatal(err)
	}
	eng := New(st)

	result, err := eng.Inspect("please run rm -rf / now", "proxy:req:/v1/test")
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	var match *Match
	for i := range result.Matches {
		if result.Matches[i].RuleName == "cmd_rm_rf_destructive" {
			match = &result.Matches[i]
		}
	}
	if match == nil {
		t.Fatalf("cmd_rm_rf_destructive did not fire; matches=%+v", result.Matches)
	}
	if match.ActivityKind != "" || match.ActivityTool != "" || match.ActivityPath != "" || match.ActivityRole != "" {
		t.Fatalf("Match activity fields should be empty without tags, got %+v", match)
	}
}
