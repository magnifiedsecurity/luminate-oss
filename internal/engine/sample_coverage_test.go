package engine

import (
	"path/filepath"
	"testing"

	"luminate/internal/rules"
	"luminate/internal/store"
	"luminate/internal/testfixtures"
)

func TestSamplesTriggerAllBuiltinRules(t *testing.T) {
	payload, err := testfixtures.Read(filepath.Join("..", "..", "samples", "all-rules-trigger-payload.txt"))
	if err != nil {
		t.Fatalf("read sample corpus: %v", err)
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	defer st.Close()
	builtin := rules.Builtin()
	if err := st.SeedBuiltinRules(builtin); err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}

	eng := New(st)
	for _, profile := range []string{"balanced", "prod"} {
		t.Run(profile, func(t *testing.T) {
			eng.SetProfile(profile)
			result, err := eng.Inspect(payload, "proxy:req:/v1/sample-coverage")
			if err != nil {
				t.Fatalf("Inspect() error = %v", err)
			}

			seen := map[string]bool{}
			for _, m := range result.Matches {
				seen[m.RuleName] = true
			}
			for _, rule := range builtin {
				if !seen[rule.Name] {
					t.Errorf("sample corpus did not trigger %s", rule.Name)
				}
			}
		})
	}
}
