// Package engine compiles detection rules and runs them against data.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"luminate/internal/store"
)

// RedactMode controls how matched content is stored in findings/requests.
type RedactMode int

const (
	// RedactNone stores the full context snippet and request preview.
	RedactNone RedactMode = iota
	// RedactHash stores a SHA-256 of the matched bytes and a "[redacted]" preview
	// (safest: no secret content on disk).
	RedactHash
	// RedactMask stores the local context window with every matched span replaced
	// by "[rule_name]" — reviewable, but the secret itself is never written. The
	// request preview stays "[redacted]" (the full payload is never stored).
	RedactMask
)

// RedactTrafficMode controls which matched bytes are scrubbed in proxied
// traffic before forwarding.
type RedactTrafficMode int

const (
	// RedactTrafficNone only records findings; no outbound traffic is scrubbed.
	RedactTrafficNone RedactTrafficMode = iota
	// RedactTrafficRule scrubs only matches from rules whose action is "redact".
	RedactTrafficRule
	// RedactTrafficAll scrubs every retained match, regardless of rule action.
	RedactTrafficAll
)

const (
	maxMatchesPerRule = 1000
	maxMatchesTotal   = 10_000
	snippetContext    = 60
	snippetMaxLen     = 200
	evidenceContext   = 320
	evidenceMaxPart   = 2 * 1024
)

// Match holds the result of a single rule firing on inspected data.
type Match struct {
	RuleID       string `json:"rule_id"`
	RuleName     string `json:"rule_name"`
	Severity     string `json:"severity"`
	Action       string `json:"action"`
	Snippet      string `json:"snippet"`
	MatchCount   int    `json:"match_count"`
	Confidence   string `json:"confidence,omitempty"`
	Category     string `json:"category,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	ActivityPath string `json:"activity_path,omitempty"`
	ActivityRole string `json:"activity_role,omitempty"`
	ActivityKind string `json:"activity_kind,omitempty"`
	ActivityTool string `json:"activity_tool,omitempty"`
}

// RedactionSpan is a byte range in inspected data that should be scrubbed
// before proxied traffic is forwarded.
type RedactionSpan struct {
	Start     int
	End       int
	RuleName  string
	JSONValue bool
}

type ActivitySpan struct {
	Start int
	End   int
	Path  string
	Role  string
	Kind  string
	Tool  string
}

// InspectResult is returned by Inspect.
type InspectResult struct {
	Matches        []Match
	Blocked        bool     // true if any enabled "block" action rule fired
	BlockingRules  []string // names of rules that triggered a block
	Redacted       bool
	RedactionRules []string
	Redactions     []RedactionSpan
}

// InspectOptions supplies presentation and transport metadata without changing
// the bytes used for matching and redaction. Preview is display-only; callers
// must set PreviewSet when an intentionally empty preview is meaningful.
type InspectOptions struct {
	Attribution      store.Attribution
	Context          context.Context
	Activities       []ActivitySpan
	Enforce          bool
	SchemaVersion    int
	Provider         string
	Preview          string
	PreviewSet       bool
	PreviewFunc      func() string
	DataSize         int
	CaptureTruncated bool
	TransactionID    string
	SessionID        string
	ParentResponseID string
	ResponseID       string
	Direction        string
	Endpoint         string
	Model            string
	ContentType      string
	Format           string
	Streamed         bool
}

// Engine compiles and caches regexes and runs detection against data.
type Engine struct {
	store           *store.Store
	inspectionSlots chan struct{}
	scanSlots       chan struct{}

	mu   sync.Mutex
	plan atomic.Pointer[compiledPolicy]

	// redact controls how matched content is stored. Set once at startup (before
	// serving); not safe to change concurrently with Inspect. Used by the inline
	// proxy so live secrets/PII never land on disk in plaintext.
	redact        RedactMode
	trafficRedact RedactTrafficMode
	profile       string
}

type compiledRule struct {
	rule   store.Rule
	re     *regexp.Regexp
	filter prefilter
}

type compiledPolicy struct {
	source *store.PolicySnapshot
	rules  []compiledRule
}

// SetRedactMode sets how matched content is stored. Call before serving.
func (e *Engine) SetRedactMode(m RedactMode) { e.redact = m }

// SetRedactTrafficMode sets which matching traffic spans are scrubbed before
// forwarding. Call before serving.
func (e *Engine) SetRedactTrafficMode(m RedactTrafficMode) { e.trafficRedact = m }

// SetProfile sets the detection tuning profile. Unknown values fall back to
// balanced. Call before serving.
func (e *Engine) SetProfile(profile string) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "strict", "balanced", "dev", "prod":
		e.profile = strings.ToLower(strings.TrimSpace(profile))
	default:
		e.profile = "balanced"
	}
}

// New creates an Engine backed by the given Store.
func New(s *store.Store) *Engine {
	return &Engine{
		store:           s,
		scanSlots:       make(chan struct{}, min(8, runtime.GOMAXPROCS(0))-1),
		inspectionSlots: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)*2)),
		profile:         "balanced",
	}
}

// Prepare validates and compiles the initial policy before admitting traffic.
func (e *Engine) Prepare() error {
	policy, err := e.store.Policy()
	if err != nil {
		return err
	}
	_, err = e.compilePolicy(policy)
	return err
}

// Inspect runs all enabled rules against data, stores findings, and returns results.
func (e *Engine) Inspect(data, source string) (InspectResult, error) {
	return e.InspectWithOptions(data, source, InspectOptions{})
}

// InspectWithOptions runs inspection while storing a normalized display
// preview and request/response metadata supplied by the transport.
func (e *Engine) InspectWithOptions(data, source string, opts InspectOptions) (InspectResult, error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case e.inspectionSlots <- struct{}{}:
		defer func() { <-e.inspectionSlots }()
	case <-ctx.Done():
		return InspectResult{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return InspectResult{}, err
	}
	policy, err := e.store.Policy()
	if err != nil {
		return InspectResult{}, fmt.Errorf("load policy: %w", err)
	}

	var result InspectResult
	var findings []store.Finding

	// Phase 1: find all matches. In mask mode we collect every matched span across
	// all rules so a snippet window can blank neighbouring secrets too.
	type hit struct {
		rule store.Rule
		locs []assessedLoc
	}
	var hits []hit
	totalMatches := 0
	var spans []maskSpan
	var redactSpans []maskSpan
	plan, err := e.compilePolicy(policy)
	if err != nil {
		return InspectResult{}, err
	}
	for candidate, locs := range e.matchRules(ctx, data, plan.rules) {
		rule := candidate.rule
		if len(locs) > maxMatchesPerRule {
			return InspectResult{}, fmt.Errorf("rule %q exceeds inspection match limit", rule.Name)
		}
		if len(locs) == 0 {
			continue
		}
		// Suppressing a noisy credential or PII alert must not expose its
		// value in another finding's nearby evidence.
		maskCandidates := e.redact == RedactMask && rule.Builtin &&
			(strings.HasPrefix(rule.Name, "secret_") || strings.HasPrefix(rule.Name, "pii_"))
		if maskCandidates {
			for _, loc := range locs {
				spans = append(spans, maskSpan{start: loc[0], end: loc[1], name: rule.Name})
			}
		}
		assessed := filterSuppressed(rule, data, source, locs, e.profile, opts.Activities, e.shouldRedactTraffic(defaultAction(rule.Action)))
		assessed = filterLearnedFalsePositives(assessed, policy)
		if len(assessed) == 0 {
			continue
		}
		if !e.retainMatchGroup(rule, data, assessed) {
			continue
		}
		totalMatches += len(assessed)
		if totalMatches > maxMatchesTotal {
			return InspectResult{}, fmt.Errorf("inspection exceeds total match limit")
		}
		hits = append(hits, hit{rule, assessed})
		action := defaultAction(rule.Action)
		if e.shouldRedactTraffic(action) {
			result.Redacted = true
			result.RedactionRules = append(result.RedactionRules, rule.Name)
			for _, l := range assessed {
				redactSpans = append(redactSpans, maskSpan{start: l.start, end: l.end, name: rule.Name})
				result.Redactions = append(result.Redactions, RedactionSpan{Start: l.start, End: l.end, RuleName: rule.Name})
			}
		}
		if e.redact == RedactMask && !maskCandidates {
			for _, l := range assessed {
				spans = append(spans, maskSpan{start: l.start, end: l.end, name: rule.Name})
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return InspectResult{}, err
	}

	// Prepare once even for finding-heavy requests. Evidence windows can
	// then jump directly to their first overlapping span.
	spans = mergeMasks(spans)
	redactSpans = mergeMasks(redactSpans)

	// Phase 2: build findings/snippets with the chosen redaction.
	for _, h := range hits {
		rule := h.rule
		if defaultAction(rule.Action) == "block" {
			result.Blocked = true
			result.BlockingRules = append(result.BlockingRules, rule.Name)
		}
		for _, first := range h.locs {
			assessment := first.assessment
			action := defaultAction(rule.Action)

			var snippet string
			var evidence findingEvidence
			switch e.redact {
			case RedactHash:
				snippet = hashMatch(data[first.start:first.end])
				evidence = hashedEvidence(data, first.start, first.end)
			case RedactMask:
				lo, hi := snippetWindow(data, first.start, first.end)
				snippet = clampSnippet(maskWindow(data[lo:hi], lo, spans))
				evidence = maskedEvidence(data, first.start, first.end, rule.Name, spans)
			case RedactNone:
				if e.shouldRedactTraffic(action) {
					lo, hi := snippetWindow(data, first.start, first.end)
					snippet = clampSnippet(maskWindow(data[lo:hi], lo, redactSpans))
					evidence = maskedEvidence(data, first.start, first.end, rule.Name, redactSpans)
				} else {
					snippet = extractSnippet(data, first.start, first.end)
					evidence = plaintextEvidence(data, first.start, first.end)
				}
			default:
				snippet = extractSnippet(data, first.start, first.end)
				evidence = plaintextEvidence(data, first.start, first.end)
			}

			m := Match{
				RuleID:       rule.ID,
				RuleName:     rule.Name,
				Severity:     rule.Severity,
				Action:       action,
				Snippet:      snippet,
				MatchCount:   1,
				Confidence:   assessment.Confidence,
				Category:     assessment.Category,
				Reason:       assessment.Reason,
				Fingerprint:  assessment.Fingerprint,
				ActivityPath: assessment.ActivityPath,
				ActivityRole: assessment.ActivityRole,
				ActivityKind: assessment.ActivityKind,
				ActivityTool: assessment.ActivityTool,
			}
			result.Matches = append(result.Matches, m)

			findings = append(findings, store.Finding{
				RuleID:            rule.ID,
				RuleName:          rule.Name,
				Severity:          rule.Severity,
				Action:            action,
				Snippet:           snippet,
				EvidenceBefore:    evidence.Before,
				EvidenceMatch:     evidence.Match,
				EvidenceAfter:     evidence.After,
				EvidenceStart:     evidence.Start,
				EvidenceEnd:       evidence.End,
				EvidenceTruncated: evidence.Truncated,
				Source:            source,
				Confidence:        assessment.Confidence,
				Category:          assessment.Category,
				Reason:            assessment.Reason,
				Fingerprint:       assessment.Fingerprint,
				ActivityPath:      assessment.ActivityPath,
				ActivityRole:      assessment.ActivityRole,
				ActivityKind:      assessment.ActivityKind,
				ActivityTool:      assessment.ActivityTool,
			})
		}
	}

	// The request preview stores the (start of the) full payload, so it is dropped
	// for both hash and mask modes — masking the whole payload would still leave
	// nearly all of it on disk.
	previewSource := data
	if opts.PreviewSet {
		previewSource = opts.Preview
	}
	if e.redact == RedactNone && !result.Redacted && opts.PreviewFunc != nil {
		previewSource = opts.PreviewFunc()
	}
	preview, truncated := store.DataPreview(previewSource)
	truncated = truncated || opts.CaptureTruncated
	if e.redact == RedactHash || e.redact == RedactMask {
		preview = "[redacted]"
	} else if result.Redacted {
		preview, truncated = store.DataPreview(maskText(data, redactSpans))
		truncated = truncated || opts.CaptureTruncated
	}
	dataSize := len(data)
	if opts.DataSize > 0 {
		dataSize = opts.DataSize
	}
	req := store.Request{
		Attribution:         opts.Attribution,
		SchemaVersion:       opts.SchemaVersion,
		Provider:            opts.Provider,
		Source:              source,
		TransactionID:       opts.TransactionID,
		SessionID:           opts.SessionID,
		ParentResponseID:    opts.ParentResponseID,
		ResponseID:          opts.ResponseID,
		Direction:           opts.Direction,
		Endpoint:            opts.Endpoint,
		Model:               opts.Model,
		ContentType:         opts.ContentType,
		Format:              opts.Format,
		Streamed:            opts.Streamed,
		InspectionTruncated: opts.CaptureTruncated,
		DataSize:            dataSize,
		DataPreview:         preview,
		Truncated:           truncated,
		FindingCount:        len(result.Matches),
		Blocked:             result.Blocked && opts.Enforce,
		WouldBlock:          result.Blocked,
	}
	if err := e.store.AddFindingsAndRequest(findings, req); err != nil {
		return InspectResult{}, fmt.Errorf("store inspection result: %w", err)
	}

	return result, nil
}

func filterLearnedFalsePositives(locs []assessedLoc, policy *store.PolicySnapshot) []assessedLoc {
	filtered := locs[:0]
	for _, loc := range locs {
		if policy.Feedback(loc.Fingerprint) != "false_positive" {
			filtered = append(filtered, loc)
		}
	}
	return filtered
}

// retainMatchGroup applies rules that depend on the complete set of retained
// candidates rather than one regex match. A lone email is commonplace in LLM
// traffic (signatures, commit metadata, support contacts) and is not a useful
// bulk-PII signal. Explicit redaction/block policy and redact-all mode still
// retain a single address so configured enforcement is never weakened.
func (e *Engine) retainMatchGroup(rule store.Rule, data string, locs []assessedLoc) bool {
	if !rule.Builtin || rule.Name != "pii_email" || defaultAction(rule.Action) != "log" || e.shouldRedactTraffic(rule.Action) {
		return true
	}
	distinct := make(map[string]struct{}, len(locs))
	for _, loc := range locs {
		distinct[strings.ToLower(strings.TrimSpace(data[loc.start:loc.end]))] = struct{}{}
		if len(distinct) >= 2 {
			return true
		}
	}
	return false
}

func defaultAction(action string) string {
	if action == "block" || action == "redact" {
		return action
	}
	return "log"
}

func (e *Engine) shouldRedactTraffic(action string) bool {
	switch e.trafficRedact {
	case RedactTrafficAll:
		return true
	case RedactTrafficRule:
		return action == "redact"
	default:
		return false
	}
}

type assessedLoc struct {
	start, end int
	assessment
}

type findingEvidence struct {
	Before    string
	Match     string
	After     string
	Start     int
	End       int
	Truncated bool
}

func filterSuppressed(rule store.Rule, data, source string, locs [][]int, profile string, activities []ActivitySpan, redact bool) []assessedLoc {
	filtered := make([]assessedLoc, 0, len(locs))
	for _, loc := range locs {
		activity := activityAt(activities, loc[0])
		if len(activities) > 0 && activity.End <= activity.Start {
			continue
		}
		a, keep := assessMatch(rule, data, source, loc[0], loc[1], profile, activity, redact)
		if !keep {
			continue
		}
		filtered = append(filtered, assessedLoc{start: loc[0], end: loc[1], assessment: a})
	}
	return filtered
}

func activityAt(activities []ActivitySpan, offset int) ActivitySpan {
	index := sort.Search(len(activities), func(index int) bool { return activities[index].End > offset })
	if index < len(activities) && activities[index].Start <= offset {
		return activities[index]
	}
	return ActivitySpan{}
}

// provenanceContext is the half-width (in bytes) of the window inspected when
// deciding whether a match sits inside this project's own rule/source text. It
// is wider than the display snippet so a match buried deep inside a long regex
// literal still sees the surrounding `Name:`/`Severity:` struct fields.
const provenanceContext = 1024

func suppressMatch(rule store.Rule, data, source string, start, end int) bool {
	snippet := strings.ToLower(extractSnippet(data, start, end))
	match := strings.ToLower(data[start:end])
	prov := strings.ToLower(contextWindow(data, start, end, provenanceContext))

	// LLM prompts often contain this project's rule definitions, source, or
	// findings as review context. Matching the detector's own regex/source text
	// is not a user/security finding.
	if looksLikeRuleDefinition(prov) {
		return true
	}

	switch rule.Name {
	case "pii_email":
		if isBenignEmail(match) {
			return true
		}
	case "secret_password", "secret_api_key", "secret_hardcoded_in_code":
		if strings.Contains(match, "${") || strings.Contains(match, "$env:") {
			return true
		}
		if strings.Contains(snippet, "environment variable") || strings.Contains(snippet, "<token") {
			return true
		}
	case "vuln_ssrf":
		if strings.Contains(match, "127.0.0.1:70") || strings.Contains(match, "127.0.0.1:80") ||
			strings.Contains(match, "127.0.0.1:90") || strings.Contains(match, "127.0.0.1:91") {
			return true
		}
	}
	_ = source
	return false
}

// benignEmails are literal addresses that appear in this project's own docs,
// tooling output, and commit metadata — never a user PII leak.
var benignEmails = []string{
	"noreply@anthropic.com",
	"noreply@github.com",
	"support@anthropic.com",
}

func isBenignEmail(match string) bool {
	parts := strings.SplitN(match, "@", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "git") {
		// git@host is the conventional SSH transport identity, not a person.
		return true
	}
	for _, e := range benignEmails {
		if strings.EqualFold(match, e) {
			return true
		}
	}
	// Placeholder/example domains reserved by RFC 2606 are documentation, not PII.
	lower := strings.ToLower(match)
	return strings.HasSuffix(lower, "@example.com") ||
		strings.HasSuffix(lower, "@example.org") ||
		strings.HasSuffix(lower, "@example.net") ||
		strings.HasSuffix(lower, ".example.com") ||
		strings.HasSuffix(lower, ".example.org") ||
		strings.HasSuffix(lower, ".example.net") ||
		strings.HasSuffix(lower, ".example") ||
		strings.HasSuffix(lower, ".invalid") ||
		strings.HasSuffix(lower, ".test") ||
		strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, "@localhost")
}

func looksLikeRuleDefinition(snippet string) bool {
	// YAML-style rule definitions (exported/imported rule files).
	if strings.Contains(snippet, "pattern:") &&
		(strings.Contains(snippet, "severity:") ||
			strings.Contains(snippet, "description:") ||
			strings.Contains(snippet, "enabled:")) {
		return true
	}
	if strings.Contains(snippet, "description:") &&
		(strings.Contains(snippet, "severity:") || strings.Contains(snippet, "enabled:")) {
		return true
	}
	// JSON-style rule definitions (the store's rules.json / findings.json).
	if strings.Contains(snippet, `"pattern"`) &&
		(strings.Contains(snippet, `"severity"`) || strings.Contains(snippet, `"description"`)) {
		return true
	}
	if strings.Contains(snippet, `"description"`) &&
		(strings.Contains(snippet, `"severity"`) || strings.Contains(snippet, `"enabled"`)) {
		return true
	}
	// Go struct literals from this project's builtin rule set (internal/rules).
	// A match buried inside a `Pattern:` regex literal sees the neighbouring
	// struct fields within the provenance window.
	if strings.Contains(snippet, "name:") && strings.Contains(snippet, "pattern:") &&
		(strings.Contains(snippet, "severity:") || strings.Contains(snippet, "enabled:")) {
		return true
	}
	if strings.Contains(snippet, "store.rule") || strings.Contains(snippet, "luminate/internal") {
		return true
	}
	return false
}

// contextWindow returns up to n bytes of data on each side of [start,end),
// clamped to valid UTF-8 rune boundaries.
func contextWindow(data string, start, end, n int) string {
	lo := start - n
	if lo < 0 {
		lo = 0
	}
	hi := end + n
	if hi > len(data) {
		hi = len(data)
	}
	for lo > 0 && !utf8.RuneStart(data[lo]) {
		lo--
	}
	for hi < len(data) && !utf8.RuneStart(data[hi]) {
		hi++
	}
	return data[lo:hi]
}

// Compile once per immutable policy snapshot. Readers retain their own
// consistent view during edits. Only the current policy stays cached.
func (e *Engine) compilePolicy(policy *store.PolicySnapshot) (*compiledPolicy, error) {
	if plan := e.plan.Load(); plan != nil && plan.source == policy {
		return plan, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.plan.Load()
	if prev != nil && prev.source == policy {
		return prev, nil
	}
	unchanged := make(map[string]compiledRule)
	if prev != nil {
		for _, c := range prev.rules {
			unchanged[c.rule.Pattern] = c
		}
	}
	plan := &compiledPolicy{source: policy}
	for rule := range policy.Rules() {
		c, ok := unchanged[rule.Pattern]
		if !ok {
			re, err := regexp.Compile(rule.Pattern)
			if err != nil {
				return nil, fmt.Errorf("compile rule %q: %w", rule.Name, err)
			}
			c = compiledRule{re: re, filter: compileFilter(rule.Pattern)}
		}
		c.rule = rule
		plan.rules = append(plan.rules, c)
	}
	e.plan.Store(plan)
	return plan, nil
}

// hashMatch returns a non-reversible identifier for a matched secret/PII value
// so findings remain useful for dedup/correlation without storing the value.
func hashMatch(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// snippetWindow returns the [lo,hi) byte range of up to snippetContext chars
// around a match, clamped to valid UTF-8 rune boundaries.
func snippetWindow(data string, start, end int) (int, int) {
	lo := start - snippetContext
	if lo < 0 {
		lo = 0
	}
	hi := end + snippetContext
	if hi > len(data) {
		hi = len(data)
	}
	for lo > 0 && !utf8.RuneStart(data[lo]) {
		lo--
	}
	for hi < len(data) && !utf8.RuneStart(data[hi]) {
		hi++
	}
	return lo, hi
}

// clampSnippet truncates a snippet to at most snippetMaxLen bytes on a rune
// boundary, appending an ellipsis when shortened.
func clampSnippet(snippet string) string {
	if len(snippet) <= snippetMaxLen {
		return snippet
	}
	i := 0
	for i < len(snippet) {
		_, size := utf8.DecodeRuneInString(snippet[i:])
		if i+size > snippetMaxLen-3 {
			break
		}
		i += size
	}
	return snippet[:i] + "…"
}

// extractSnippet returns the clamped context window around a match (full content).
func extractSnippet(data string, start, end int) string {
	lo, hi := snippetWindow(data, start, end)
	return clampSnippet(data[lo:hi])
}

func plaintextEvidence(data string, start, end int) findingEvidence {
	beforeLo, beforeHi := evidenceBeforeWindow(data, start)
	afterLo, afterHi := evidenceAfterWindow(data, end)
	return findingEvidence{
		Before:    clampEvidencePart(data[beforeLo:beforeHi]),
		Match:     clampEvidencePart(data[start:end]),
		After:     clampEvidencePart(data[afterLo:afterHi]),
		Start:     start,
		End:       end,
		Truncated: beforeLo > 0 || afterHi < len(data) || end-start > evidenceMaxPart,
	}
}

func maskedEvidence(data string, start, end int, name string, spans []maskSpan) findingEvidence {
	beforeLo, beforeHi := evidenceBeforeWindow(data, start)
	afterLo, afterHi := evidenceAfterWindow(data, end)
	return findingEvidence{
		Before:    clampEvidencePart(maskWindow(data[beforeLo:beforeHi], beforeLo, spans)),
		Match:     "[matched:" + name + "]",
		After:     clampEvidencePart(maskWindow(data[afterLo:afterHi], afterLo, spans)),
		Start:     start,
		End:       end,
		Truncated: beforeLo > 0 || afterHi < len(data),
	}
}

func hashedEvidence(data string, start, end int) findingEvidence {
	return findingEvidence{
		Match: hashMatch(data[start:end]),
		Start: start,
		End:   end,
	}
}

func evidenceBeforeWindow(data string, start int) (int, int) {
	lo := start - evidenceContext
	if lo < 0 {
		lo = 0
	}
	for lo > 0 && !utf8.RuneStart(data[lo]) {
		lo--
	}
	return lo, start
}

func evidenceAfterWindow(data string, end int) (int, int) {
	hi := end + evidenceContext
	if hi > len(data) {
		hi = len(data)
	}
	for hi < len(data) && !utf8.RuneStart(data[hi]) {
		hi++
	}
	return end, hi
}

func clampEvidencePart(s string) string {
	if len(s) <= evidenceMaxPart {
		return s
	}
	i := 0
	for i < len(s) {
		_, size := utf8.DecodeRuneInString(s[i:])
		if i+size > evidenceMaxPart-3 {
			break
		}
		i += size
	}
	return s[:i] + "…"
}

// maskSpan is a matched byte range tagged with the rule that produced it.
type maskSpan struct {
	start, end int
	name       string
}

func mergeMasks(spans []maskSpan) []maskSpan {
	if len(spans) < 2 {
		return spans
	}
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	merged := spans[:1]
	for _, span := range spans[1:] {
		prev := &merged[len(merged)-1]
		if span.start < prev.end {
			prev.end = max(prev.end, span.end)
		} else {
			merged = append(merged, span)
		}
	}
	return merged
}

// maskWindow renders a window using sorted, non-overlapping masks.
func maskWindow(window string, base int, spans []maskSpan) string {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end > base })
	if i == len(spans) || spans[i].start >= base+len(window) {
		return window
	}
	var b strings.Builder
	cursor := 0
	for _, span := range spans[i:] {
		if span.start >= base+len(window) {
			break
		}
		b.WriteString(window[cursor:max(0, span.start-base)])
		b.WriteString("[" + span.name + "]")
		cursor = min(len(window), span.end-base)
	}
	b.WriteString(window[cursor:])
	return b.String()
}

func maskText(s string, spans []maskSpan) string {
	return maskWindow(s, 0, mergeMasks(spans))
}
