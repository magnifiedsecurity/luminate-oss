// Package testfixtures renders synthetic inputs for detector tests and manual
// checks. Values are deterministic and derived solely from public labels.
package testfixtures

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"text/template"
)

func value(label string, length int) string {
	sum := sha256.Sum256([]byte("luminate test fixture: " + label))
	return hex.EncodeToString(sum[:])[:length]
}

func AWSID() string  { return "AKIA" + strings.ToUpper(value("aws", 16)) }
func GitLab() string { return "glpat-" + value("gitlab", 24) }
func APIKey() string { return value("api", 32) }

// PEM wraps inert text, never actual private key material.
func PEM(kind string) string {
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte("fixture")})))
}

func jwt() string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"HS256"}`)) + "." + encode([]byte(`{"sub":"fixture"}`)) + "." + encode([]byte("invalid signature"))
}

// Read expands only synthetic values. Unknown names fail the test instead of
// silently dropping part of a detector's coverage.
func Read(path string) (string, error) {
	source, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	t, err := template.New(path).Option("missingkey=error").Parse(string(source))
	if err != nil {
		return "", err
	}
	values := map[string]string{
		"AWSID":       AWSID(),
		"AWSSecret":   value("aws secret", 40),
		"PEM":         PEM("RSA PRIVATE KEY"),
		"JWT":         jwt(),
		"GitHub":      "ghp_" + value("github", 36),
		"Slack":       "xoxb-" + value("slack", 24),
		"Stripe":      "sk_test_" + value("stripe", 24),
		"OpenAI":      "sk-proj-" + value("openai", 40),
		"Anthropic":   "sk-ant-api03-" + value("anthropic", 44),
		"GCP":         "AIza" + value("gcp", 35),
		"Azure":       value("azure", 48),
		"APIKey":      APIKey(),
		"Password":    value("password", 20),
		"Bearer":      value("bearer", 36),
		"Session":     value("session", 36),
		"GitLab":      GitLab(),
		"FineGrained": "github_pat_" + value("fine grained", 36),
		"NPM":         "npm_" + value("npm", 32),
		"PyPI":        "pypi-" + value("pypi", 48),
		"HF":          "hf_" + value("hf", 32),
		"SendGrid":    "SG." + value("id", 22) + "." + value("sendgrid", 26),
		"Twilio":      "SK" + value("twilio", 32),
		"Datadog":     value("datadog", 36),
		"Vault":       "hvs." + value("vault", 24),
		"SAS":         value("sas", 32),
		"Certificate": base64.StdEncoding.EncodeToString([]byte("synthetic certificate fixture data")),
		"DockerAuth":  base64.StdEncoding.EncodeToString([]byte("fixture:" + value("docker", 12))),
	}
	var out strings.Builder
	if err := t.Execute(&out, values); err != nil {
		return "", err
	}
	return out.String(), nil
}
