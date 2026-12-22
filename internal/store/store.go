// Package store provides file-based persistence for rules, findings, and requests.
// It has zero external dependencies — UUIDs are generated via crypto/rand and
// traffic is stored in an append-only journal under the configured directory.
package store

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxFindings    = 10_000
	maxRequests    = 5_000
	maxDataPreview = 64 * 1024 // 64 KB stored per request for review
)

// Rule is a regex-based detection rule.
type Rule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Severity    string `json:"severity"` // critical | high | medium | warn | low | info
	Action      string `json:"action"`   // log | block | redact
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
	CreatedAt   string `json:"created_at"`
}

// Finding is a single detection result.
type Finding struct {
	Attribution
	ID                string `json:"id"`
	RequestID         string `json:"request_id,omitempty"`
	RuleID            string `json:"rule_id"`
	RuleName          string `json:"rule_name"`
	Severity          string `json:"severity"`
	Action            string `json:"action"`
	Snippet           string `json:"snippet"`
	EvidenceBefore    string `json:"evidence_before,omitempty"`
	EvidenceMatch     string `json:"evidence_match,omitempty"`
	EvidenceAfter     string `json:"evidence_after,omitempty"`
	EvidenceStart     int    `json:"evidence_start,omitempty"`
	EvidenceEnd       int    `json:"evidence_end,omitempty"`
	EvidenceTruncated bool   `json:"evidence_truncated,omitempty"`
	Source            string `json:"source"`
	Confidence        string `json:"confidence,omitempty"`
	Category          string `json:"category,omitempty"`
	Reason            string `json:"reason,omitempty"`
	Fingerprint       string `json:"fingerprint,omitempty"`
	ActivityPath      string `json:"activity_path,omitempty"`
	ActivityRole      string `json:"activity_role,omitempty"`
	ActivityKind      string `json:"activity_kind,omitempty"`
	ActivityTool      string `json:"activity_tool,omitempty"`
	CreatedAt         string `json:"created_at"`
}

// FindingReview records an analyst disposition in a dashboard-owned sidecar.
// Fingerprints allow the gateway to suppress future exact-match findings for
// every rule action without rewriting the gateway-owned traffic journal.
type FindingReview struct {
	FindingID   string `json:"finding_id"`
	Fingerprint string `json:"fingerprint,omitempty"`
	RuleName    string `json:"rule_name,omitempty"`
	Status      string `json:"status"`
	ReviewedAt  string `json:"reviewed_at"`
	ReviewedBy  string `json:"reviewed_by"`
}

// FindingFilter holds optional filters for querying findings.
type FindingFilter struct {
	RuleName string
	Severity string
	Since    time.Time
	Limit    int
}

// Request records metadata and a preview of inspected proxy traffic.
type Request struct {
	Attribution
	ID                    string `json:"id"`
	Sequence              uint64 `json:"sequence,omitempty"`
	SchemaVersion         int    `json:"schema_version,omitempty"`
	Provider              string `json:"provider,omitempty"`
	Source                string `json:"source"`
	TransactionID         string `json:"transaction_id,omitempty"`
	SessionID             string `json:"session_id,omitempty"`
	ParentResponseID      string `json:"parent_response_id,omitempty"`
	ResponseID            string `json:"response_id,omitempty"`
	Direction             string `json:"direction,omitempty"`
	Endpoint              string `json:"endpoint,omitempty"`
	Model                 string `json:"model,omitempty"`
	ContentType           string `json:"content_type,omitempty"`
	Format                string `json:"format,omitempty"`
	Streamed              bool   `json:"streamed,omitempty"`
	InspectionTruncated   bool   `json:"inspection_truncated,omitempty"`
	DataSize              int    `json:"data_size"`
	DataPreview           string `json:"data_preview"` // up to 64 KB of inspected content
	Truncated             bool   `json:"truncated"`    // true when the preview or inspection capture is incomplete
	FindingCount          int    `json:"finding_count"`
	StoredFindingCount    int    `json:"stored_finding_count,omitempty"`
	DuplicateFindingCount int    `json:"duplicate_finding_count,omitempty"`
	Blocked               bool   `json:"blocked"`
	WouldBlock            bool   `json:"would_block,omitempty"`
	CreatedAt             string `json:"created_at"`
}

// RequestFilter holds optional filters for querying requests.
type RequestFilter struct {
	Since time.Time
	Limit int
}

// Store persists rules as JSON and traffic as transactional JSONL entries.
type Store struct {
	dir            string
	mu             sync.Mutex
	policyMu       sync.Mutex
	policy         atomic.Pointer[cachedPolicy]
	rulesRequired  bool
	rules          []Rule
	validatedRules map[string]bool
	trafficWindow
	journalBytes    int64
	compactionDrops int
	writeErr        error
	queueMu         sync.Mutex
	queue           []*pendingTraffic
	writerRunning   bool
	writerDone      chan struct{}
	closed          bool
	nextSequence    uint64
	trafficStats    TrafficStats
	syncTraffic     func(*os.File) error
}

// New opens (or creates) the store directory and loads existing data.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	s := &Store{dir: dir}
	if err := s.load(); err != nil {
		return nil, err
	}
	for _, entry := range s.entries {
		s.nextSequence = max(s.nextSequence, entry.Request.Sequence)
	}
	return s, nil
}

// Close rejects new writes and waits for all accepted writes to finish.
func (s *Store) Close() error {
	s.queueMu.Lock()
	s.closed = true
	done := s.writerDone
	s.queueMu.Unlock()
	if done != nil {
		<-done
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeErr
}

// ---- seeding ----------------------------------------------------------------

// SeedBuiltinRules upserts built-in rules: inserts new ones and removes
// built-ins that no longer ship. Existing built-ins keep dashboard-configured
// values across restarts.
func (s *Store) SeedBuiltinRules(rules []Rule) error {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	defer s.policy.Store(nil)

	current := make(map[string]bool, len(rules))
	for _, r := range rules {
		current[r.Name] = true
	}
	kept := s.rules[:0]
	for _, r := range s.rules {
		if !r.Builtin || current[r.Name] {
			kept = append(kept, r)
		}
	}
	s.rules = kept

	idx := make(map[string]int, len(s.rules))
	for i, r := range s.rules {
		idx[r.Name] = i
	}

	for _, r := range rules {
		r.Builtin = true
		r.Action = defaultAction(r.Action)
		if i, exists := idx[r.Name]; exists {
			if s.rules[i].Builtin && r.Name == "secret_private_key" && s.rules[i].Pattern == `-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----` {
				s.rules[i].Pattern = r.Pattern
			}
			// Preserve ID, enabled/action, editable definition fields, and
			// created_at. Fill blanks for stores created by older builds.
			if s.rules[i].Pattern == "" {
				s.rules[i].Pattern = r.Pattern
			}
			if s.rules[i].Severity == "" {
				s.rules[i].Severity = r.Severity
			}
			if s.rules[i].Description == "" {
				s.rules[i].Description = r.Description
			}
			s.rules[i].Builtin = true
		} else {
			r.ID = newID()
			r.CreatedAt = now()
			r.Enabled = true
			s.rules = append(s.rules, r)
			idx[r.Name] = len(s.rules) - 1
		}
	}
	return s.saveRules()
}

func (s *Store) EnabledRules() ([]Rule, error) {
	snapshot, err := s.Policy()
	if err != nil {
		return nil, err
	}
	return append([]Rule(nil), snapshot.rules...), nil
}

// FindingFeedback returns the effective analyst disposition by fingerprint.
// A confirmed review overrides a false-positive review for the same exact
// signal, keeping conflicting feedback fail-safe.
func (s *Store) FindingFeedback() (map[string]string, error) {
	snapshot, err := s.Policy()
	if err != nil {
		return nil, err
	}
	return maps.Clone(snapshot.feedback), nil
}

// ---- findings ---------------------------------------------------------------

func (s *Store) AddFindingsAndRequest(findings []Finding, r Request) error {
	return s.enqueueTraffic(findings, r)
}

func (s *Store) GetFindings(f FindingFilter) ([]Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	limit := clamp(f.Limit, 50, 200)
	var out []Finding
	for i := len(s.entries) - 1; i >= 0; i-- {
		for _, v := range s.entries[i].Findings {
			if f.RuleName != "" && v.RuleName != f.RuleName {
				continue
			}
			if f.Severity != "" && v.Severity != f.Severity {
				continue
			}
			if !f.Since.IsZero() {
				t, err := time.Parse(time.RFC3339, v.CreatedAt)
				if err != nil || t.Before(f.Since) {
					continue
				}
			}
			out = append(out, v)
			if len(out) >= limit {
				return out, nil
			}
		}
	}
	return out, nil
}

// ---- requests ---------------------------------------------------------------

// ClearTraffic removes findings and requests while preserving rules and feedback.
func (s *Store) ClearTraffic() error {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if s.writerRunning {
		return fmt.Errorf("cannot clear traffic while writes are pending")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.replaceJournal(nil); err != nil {
		return err
	}
	s.trafficWindow = trafficWindow{}
	s.nextSequence = 0
	return s.removeLegacyTraffic()
}

// ClearTrafficFiles resets traffic files without loading them first. It is used
// by the maintenance command so corrupt traffic files can still be recovered.
func ClearTrafficFiles(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create store dir: %w", err)
	}
	return (&Store{dir: dir}).ClearTraffic()
}

func (s *Store) GetRequests(f RequestFilter) ([]Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	limit := clamp(f.Limit, 50, 200)
	var out []Request
	for i := len(s.entries) - 1; i >= 0; i-- {
		r := s.entries[i].Request
		if r.ID == "" {
			continue
		}
		if !f.Since.IsZero() {
			t, err := time.Parse(time.RFC3339, r.CreatedAt)
			if err != nil || t.Before(f.Since) {
				continue
			}
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ---- persistence ------------------------------------------------------------

func (s *Store) load() error {
	if err := s.loadRules(); err != nil {
		return err
	}
	return s.loadTraffic()
}

func (s *Store) loadRules() error {
	var rules []Rule
	if err := s.loadJSONStrict("rules.json", &rules); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	s.rulesRequired = true
	validated := make(map[string]bool)
	for _, rule := range rules {
		if rule.Enabled {
			if rule.Pattern == "" {
				return fmt.Errorf("rule %q has an empty pattern", rule.Name)
			}
			if !s.validatedRules[rule.Pattern] {
				if _, err := regexp.Compile(rule.Pattern); err != nil {
					return fmt.Errorf("invalid rule %q: %w", rule.Name, err)
				}
			}
			validated[rule.Pattern] = true
		}
	}
	s.validatedRules = validated
	s.rules = rules
	return nil
}

func (s *Store) loadJSONOptional(name string, v any) error {
	err := s.loadJSONStrict(name, v)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) loadJSONStrict(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return fmt.Errorf("empty %s", name)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

func (s *Store) saveRules() error {
	if err := s.writeJSON("rules.json", s.rules); err != nil {
		return err
	}
	s.rulesRequired = true
	return nil
}

func (s *Store) writeJSON(name string, v any) error {
	// Indented for human readability when reviewing the store files directly.
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", name, err)
	}
	dest := filepath.Join(s.dir, name)
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := os.Rename(tmp, dest); err != nil {
		return fmt.Errorf("rename %s: %w", name, err)
	}
	return nil
}

// ---- helpers ----------------------------------------------------------------

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // UUID v4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func clamp(n, def, max int) int {
	if n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func defaultAction(a string) string {
	switch a {
	case "block", "redact":
		return a
	default:
		return "log"
	}
}

// DataPreview truncates data to maxDataPreview bytes at a valid UTF-8 boundary.
func DataPreview(data string) (preview string, truncated bool) {
	if len(data) <= maxDataPreview {
		return data, false
	}
	i := maxDataPreview
	for i > 0 && data[i]&0xC0 == 0x80 {
		i--
	}
	return data[:i], true
}
