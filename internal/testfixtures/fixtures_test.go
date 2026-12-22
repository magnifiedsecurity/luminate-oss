package testfixtures_test

import (
	"regexp"
	"strings"
	"testing"

	"luminate/internal/rules"
	"luminate/internal/testfixtures"
)

func TestSecretExamples(t *testing.T) {
	input, err := testfixtures.Read("../../tests/rule_secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	examples := make(map[string]string)
	for _, section := range strings.Split(input, "\n--- ")[1:] {
		name, sample, ok := strings.Cut(section, " ---\n")
		if !ok {
			t.Fatal("malformed sample heading")
		}
		examples[name] = sample
	}
	for _, rule := range rules.Builtin() {
		if strings.HasPrefix(rule.Name, "secret_") && !regexp.MustCompile(rule.Pattern).MatchString(examples[rule.Name]) {
			t.Errorf("missing or incorrect sample for %s", rule.Name)
		}
	}
}

func TestManualFixturesRender(t *testing.T) {
	for _, name := range []string{"rule_cmd.txt", "rule_compliance.txt"} {
		if _, err := testfixtures.Read("../../tests/" + name); err != nil {
			t.Fatal(err)
		}
	}
}
