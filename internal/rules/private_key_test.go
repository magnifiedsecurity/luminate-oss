package rules

import (
	"regexp"
	"strings"
	"testing"

	"luminate/internal/testfixtures"
)

func TestPrivateKeyDetectorConsumesPEMMaterial(t *testing.T) {
	var detector *regexp.Regexp
	for _, rule := range Builtin() {
		if rule.Name == "secret_private_key" {
			detector = regexp.MustCompile(rule.Pattern)
		}
	}
	if detector == nil {
		t.Fatal("private-key detector missing")
	}
	// Exercise truncated keys and legacy headers using the same inert PEM.
	rsa := strings.Split(testfixtures.PEM("RSA PRIVATE KEY"), "\n")
	for _, payload := range []string{
		testfixtures.PEM("PRIVATE KEY"),
		strings.Join([]string{rsa[0], rsa[1], rsa[1]}, "\r\n"),
		testfixtures.PEM("ENCRYPTED PRIVATE KEY"),
		strings.Join([]string{rsa[0], "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC,0011223344556677", "", rsa[1], rsa[1]}, "\n"),
	} {
		if matched := detector.FindString(payload); matched != payload {
			t.Fatalf("PEM material left outside match: %q of %q", matched, payload)
		}
	}
}
