package engine

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"luminate/internal/rules"
	"luminate/internal/store"
)

func TestRegressionMaskOverlap(t *testing.T) {
	actual := maskText("ABCDEFGHIJ", []maskSpan{{start: 0, end: 5, name: "short"}, {start: 3, end: 10, name: "long"}})
	if strings.Contains(actual, "FGHIJ") {
		t.Errorf("stored evidence leaks overlapping suffix: %s", actual)
	}
}

func TestRegressionFindingsForEveryActivity(t *testing.T) {
	storage, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SeedBuiltinRules([]store.Rule{{Name: "custom_block", Pattern: "BANME", Severity: "critical", Action: "block"}}); err != nil {
		t.Fatal(err)
	}
	detector := New(storage)
	_, err = detector.InspectWithOptions("BANME BANME", "proxy:req:/v1/test", InspectOptions{Activities: []ActivitySpan{
		{Start: 0, End: 5, Path: "$.messages[0].content", Role: "user"},
		{Start: 6, End: 11, Path: "$.messages[1].content", Role: "tool"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	findings, err := storage.GetFindings(store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d finding(s); second activity has no finding", len(findings))
	}
	if findings[0].ActivityPath == findings[1].ActivityPath || findings[0].ActivityRole == findings[1].ActivityRole {
		t.Fatalf("per-occurrence activity metadata lost: %+v", findings)
	}
}

func TestRegressionMaskDoesNotStorePrivateKeyMaterial(t *testing.T) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}))
	storage, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SeedBuiltinRules(rules.Builtin()); err != nil {
		t.Fatal(err)
	}
	detector := New(storage)
	detector.SetRedactMode(RedactMask)
	if _, err := detector.Inspect(payload, "proxy:req:/v1/test"); err != nil {
		t.Fatal(err)
	}
	findings, err := storage.GetFindings(store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, finding := range findings {
		if strings.Contains(finding.Snippet+finding.EvidenceBefore+finding.EvidenceMatch+finding.EvidenceAfter, base64.StdEncoding.EncodeToString(encoded)) {
			t.Fatal("masked evidence contains private key material")
		}
		if finding.RuleName != "secret_private_key" {
			continue
		}
		found = true
		reconstructed, _ := pem.Decode([]byte("-----BEGIN PRIVATE KEY-----" + finding.EvidenceAfter))
		if reconstructed == nil {
			continue
		}
		if _, err := x509.ParsePKCS8PrivateKey(reconstructed.Bytes); err == nil {
			t.Error("complete private key reconstructed from masked finding evidence")
		}
	}
	if !found {
		t.Fatal("private key was not detected")
	}
}
