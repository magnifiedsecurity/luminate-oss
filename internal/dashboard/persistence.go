package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"luminate/internal/store"
)

func readJSON(path string, dest any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, dest); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	return nil
}

func (s *server) storeForProvider(provider string) (StoreRef, bool) {
	for _, ref := range s.opts.Stores {
		if ref.Name == provider {
			return ref, true
		}
	}
	return StoreRef{}, false
}

func (s *server) setFindingReview(provider, findingID, status, actor string) error {
	if status != "unreviewed" && status != "confirmed" && status != "false_positive" {
		return fmt.Errorf("invalid finding review status")
	}
	ref, ok := s.storeForProvider(provider)
	if !ok {
		return fmt.Errorf("unknown provider %q", provider)
	}
	s.findingMu.Lock()
	defer s.findingMu.Unlock()
	findings, _, err := store.LoadTraffic(ref.Path)
	if err != nil {
		return err
	}
	found := false
	var reviewedFinding store.Finding
	retainedFindingIDs := make(map[string]bool, len(findings))
	for _, finding := range findings {
		retainedFindingIDs[finding.ID] = true
		if finding.ID == findingID {
			found = true
			reviewedFinding = finding
		}
	}
	if !found {
		return fmt.Errorf("finding not found")
	}
	var reviews []FindingReview
	path := filepath.Join(ref.Path, "finding_reviews.json")
	if err := readJSON(path, &reviews); err != nil {
		return err
	}
	updated := reviews[:0]
	for _, review := range reviews {
		if review.FindingID != findingID && retainedFindingIDs[review.FindingID] {
			updated = append(updated, review)
		}
	}
	if status != "unreviewed" {
		updated = append([]FindingReview{{
			FindingID:   findingID,
			Fingerprint: reviewedFinding.Fingerprint,
			RuleName:    reviewedFinding.RuleName,
			Status:      status,
			ReviewedAt:  time.Now().UTC().Format(time.RFC3339),
			ReviewedBy:  fallback(actor, "unknown"),
		}}, updated...)
	}
	return writeJSON(path, updated)
}

func (s *server) readRules(provider string) (StoreRef, []store.Rule, error) {
	ref, ok := s.storeForProvider(provider)
	if !ok {
		return StoreRef{}, nil, fmt.Errorf("unknown provider %q", provider)
	}
	var rules []store.Rule
	path := filepath.Join(ref.Path, "rules.json")
	if err := readJSON(path, &rules); err != nil {
		return ref, nil, err
	}
	return ref, rules, nil
}

func (s *server) writeRules(provider string, rules []store.Rule) error {
	ref, ok := s.storeForProvider(provider)
	if !ok {
		return fmt.Errorf("unknown provider %q", provider)
	}
	return writeJSON(filepath.Join(ref.Path, "rules.json"), rules)
}

func (s *server) writeRuleAudit(provider string, entry RuleAuditEntry) error {
	ref, ok := s.storeForProvider(provider)
	if !ok {
		return fmt.Errorf("unknown provider %q", provider)
	}
	if entry.ID == "" {
		entry.ID = newToken()
	}
	if entry.CreatedAt == "" {
		entry.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if entry.Actor == "" {
		entry.Actor = "unknown"
	}
	var entries []RuleAuditEntry
	path := filepath.Join(ref.Path, "rule_audit.json")
	if err := readJSON(path, &entries); err != nil {
		return err
	}
	entries = append([]RuleAuditEntry{entry}, entries...)
	if len(entries) > 1000 {
		entries = entries[:1000]
	}
	return writeJSON(path, entries)
}

func (s *server) addRule(provider string, rule store.Rule, actor string) error {
	if provider == "all" {
		return s.addRuleToAllProviders(rule, actor)
	}
	_, rules, err := s.readRules(provider)
	if err != nil {
		return err
	}
	for _, existing := range rules {
		if strings.EqualFold(existing.Name, rule.Name) {
			return fmt.Errorf("rule %q already exists for %s", rule.Name, provider)
		}
	}
	rules = append(rules, rule)
	if err := s.writeRules(provider, rules); err != nil {
		return err
	}
	return s.writeRuleAudit(provider, RuleAuditEntry{
		Action:   "create",
		Actor:    actor,
		Provider: provider,
		RuleID:   rule.ID,
		RuleName: rule.Name,
		After:    rule,
	})
}

func (s *server) addRuleToAllProviders(rule store.Rule, actor string) error {
	for _, ref := range s.opts.Stores {
		_, rules, err := s.readRules(ref.Name)
		if err != nil {
			return err
		}
		for _, existing := range rules {
			if strings.EqualFold(existing.Name, rule.Name) {
				return fmt.Errorf("rule %q already exists for %s", rule.Name, ref.Name)
			}
		}
	}
	for _, ref := range s.opts.Stores {
		next := rule
		next.ID = newToken()
		if err := s.addRule(ref.Name, next, actor); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) updateRule(provider, id string, r *http.Request) error {
	if provider == "all" {
		return s.updateBuiltinRuleEverywhere(id, r)
	}
	_, rules, err := s.readRules(provider)
	if err != nil {
		return err
	}
	idx := -1
	for i := range rules {
		if rules[i].ID == id || (rules[i].Builtin && rules[i].Name == id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("rule not found")
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	before := rules[idx]
	rule := before
	if _, ok := r.PostForm["enabled"]; ok {
		enabled, preserve, err := cleanEnabledUpdate(r.PostForm.Get("enabled"))
		if err != nil {
			return err
		}
		if !preserve {
			rule.Enabled = enabled
		}
	}
	if _, ok := r.PostForm["action"]; ok {
		action, preserve, err := cleanActionUpdate(r.PostForm.Get("action"))
		if err != nil {
			return err
		}
		if !preserve {
			rule.Action = action
		}
	}
	if _, ok := r.PostForm["severity"]; ok {
		severity, preserve, err := cleanSeverityUpdate(r.PostForm.Get("severity"))
		if err != nil {
			return err
		}
		if !preserve {
			rule.Severity = severity
		}
	}
	if !rule.Builtin {
		if _, ok := r.PostForm["name"]; ok {
			name := strings.TrimSpace(r.PostForm.Get("name"))
			if name == "" {
				return fmt.Errorf("rule name is required")
			}
			for i, existing := range rules {
				if i != idx && strings.EqualFold(existing.Name, name) {
					return fmt.Errorf("rule %q already exists for %s", name, provider)
				}
			}
			rule.Name = name
		}
	}
	if _, ok := r.PostForm["pattern"]; ok {
		pattern := strings.TrimSpace(r.PostForm.Get("pattern"))
		if err := validatePattern(pattern); err != nil {
			return err
		}
		rule.Pattern = pattern
	}
	if _, ok := r.PostForm["description"]; ok {
		rule.Description = strings.TrimSpace(r.PostForm.Get("description"))
	}
	rules[idx] = rule
	if err := s.writeRules(provider, rules); err != nil {
		return err
	}
	return s.writeRuleAudit(provider, RuleAuditEntry{
		Action:   "update",
		Actor:    actorFromRequest(r),
		Provider: provider,
		RuleID:   rule.ID,
		RuleName: rule.Name,
		Before:   before,
		After:    rule,
	})
}

func (s *server) updateBuiltinRuleEverywhere(name string, r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	providers, err := s.builtinRuleProviders(name)
	if err != nil {
		return err
	}
	for _, provider := range providers {
		if err := s.updateRule(provider, name, r); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) deleteRule(provider, id string, r *http.Request) error {
	return s.deleteRuleWithActor(provider, id, actorFromRequest(r))
}

func (s *server) deleteRuleWithActor(provider, id, actor string) error {
	_, rules, err := s.readRules(provider)
	if err != nil {
		return err
	}
	for i, rule := range rules {
		if rule.ID != id {
			continue
		}
		if rule.Builtin {
			return fmt.Errorf("built-in rules cannot be deleted")
		}
		rules = append(rules[:i], rules[i+1:]...)
		if err := s.writeRules(provider, rules); err != nil {
			return err
		}
		return s.writeRuleAudit(provider, RuleAuditEntry{
			Action:   "delete",
			Actor:    actor,
			Provider: provider,
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Before:   rule,
		})
	}
	return fmt.Errorf("rule not found")
}

func (s *server) deleteSelectedCustomRules(selected []string, actor string) error {
	type target struct {
		provider string
		id       string
	}
	targets := make([]target, 0, len(selected))
	for _, raw := range selected {
		provider, id, err := parseRuleSelection(raw, false)
		if err != nil {
			return err
		}
		_, rules, err := s.readRules(provider)
		if err != nil {
			return err
		}
		found := false
		for _, rule := range rules {
			if rule.ID != id {
				continue
			}
			found = true
			if rule.Builtin {
				return fmt.Errorf("built-in rules cannot be bulk deleted")
			}
			break
		}
		if !found {
			return fmt.Errorf("rule %q not found for %s", id, provider)
		}
		targets = append(targets, target{provider: provider, id: id})
	}
	for _, target := range targets {
		if err := s.deleteRuleWithActor(target.provider, target.id, actor); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) setSelectedRulesEnabled(selected []string, enabled bool, actor string) error {
	targets, err := s.selectedRuleTargets(selected)
	if err != nil {
		return err
	}
	for _, target := range targets {
		if target.provider == "all" {
			if err := s.setBuiltinEnabledEverywhere(target.id, enabled, actor); err != nil {
				return err
			}
			continue
		}
		if err := s.setRuleEnabled(target.provider, target.id, enabled, actor); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) setSelectedRulesAction(selected []string, action string, actor string) error {
	action, err := cleanAction(action)
	if err != nil {
		return err
	}
	targets, err := s.selectedRuleTargets(selected)
	if err != nil {
		return err
	}
	for _, target := range targets {
		if target.provider == "all" {
			if err := s.setBuiltinActionEverywhere(target.id, action, actor); err != nil {
				return err
			}
			continue
		}
		if err := s.setRuleAction(target.provider, target.id, action, actor); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) selectedRuleTargets(selected []string) ([]struct {
	provider string
	id       string
}, error) {
	type target struct {
		provider string
		id       string
	}
	seen := map[string]bool{}
	targets := make([]target, 0, len(selected))
	for _, raw := range selected {
		provider, id, err := parseRuleSelection(raw, true)
		if err != nil {
			return nil, err
		}
		key := provider + "\x00" + id
		if seen[key] {
			continue
		}
		seen[key] = true
		targets = append(targets, target{provider: provider, id: id})
	}
	for _, target := range targets {
		if target.provider == "all" {
			if err := s.validateBuiltinRuleEverywhere(target.id); err != nil {
				return nil, err
			}
			continue
		}
		if _, _, err := s.findRule(target.provider, target.id); err != nil {
			return nil, err
		}
	}
	out := make([]struct {
		provider string
		id       string
	}, 0, len(targets))
	for _, target := range targets {
		out = append(out, struct {
			provider string
			id       string
		}{provider: target.provider, id: target.id})
	}
	return out, nil
}

func (s *server) deleteSelectedCustomRulesOnly(selected []string, actor string) error {
	var custom []string
	for _, raw := range selected {
		provider, id, err := parseRuleSelection(raw, true)
		if err != nil {
			return err
		}
		if provider == "all" {
			continue
		}
		_, rule, err := s.findRule(provider, id)
		if err != nil {
			return err
		}
		if rule.Builtin {
			continue
		}
		custom = append(custom, provider+"|"+id)
	}
	if len(custom) == 0 {
		return nil
	}
	return s.deleteSelectedCustomRules(custom, actor)
}

func (s *server) validateBuiltinRuleEverywhere(name string) error {
	_, err := s.builtinRuleProviders(name)
	return err
}

func (s *server) builtinRuleProviders(name string) ([]string, error) {
	var providers []string
	for _, ref := range s.opts.Stores {
		_, rules, err := s.readRules(ref.Name)
		if err != nil {
			return nil, err
		}
		for _, rule := range rules {
			if rule.Builtin && rule.Name == name {
				providers = append(providers, ref.Name)
				break
			}
		}
	}
	if len(providers) == 0 {
		return nil, fmt.Errorf("built-in rule %q not found", name)
	}
	return providers, nil
}

func (s *server) setBuiltinEnabledEverywhere(name string, enabled bool, actor string) error {
	providers, err := s.builtinRuleProviders(name)
	if err != nil {
		return err
	}
	for _, provider := range providers {
		if err := s.setRuleEnabled(provider, name, enabled, actor); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) setBuiltinActionEverywhere(name string, action string, actor string) error {
	providers, err := s.builtinRuleProviders(name)
	if err != nil {
		return err
	}
	for _, provider := range providers {
		if err := s.setRuleAction(provider, name, action, actor); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) findRule(provider, id string) (int, store.Rule, error) {
	_, rules, err := s.readRules(provider)
	if err != nil {
		return -1, store.Rule{}, err
	}
	for i, rule := range rules {
		if rule.ID == id || (rule.Builtin && rule.Name == id) {
			return i, rule, nil
		}
	}
	return -1, store.Rule{}, fmt.Errorf("rule %q not found for %s", id, provider)
}

func (s *server) setRuleEnabled(provider, id string, enabled bool, actor string) error {
	_, rules, err := s.readRules(provider)
	if err != nil {
		return err
	}
	idx := -1
	for i := range rules {
		if rules[i].ID == id || (rules[i].Builtin && rules[i].Name == id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("rule %q not found for %s", id, provider)
	}
	before := rules[idx]
	after := before
	after.Enabled = enabled
	rules[idx] = after
	if err := s.writeRules(provider, rules); err != nil {
		return err
	}
	return s.writeRuleAudit(provider, RuleAuditEntry{
		Action:   "update",
		Actor:    actor,
		Provider: provider,
		RuleID:   after.ID,
		RuleName: after.Name,
		Before:   before,
		After:    after,
	})
}

func (s *server) setRuleAction(provider, id string, action string, actor string) error {
	action, err := cleanAction(action)
	if err != nil {
		return err
	}
	_, rules, err := s.readRules(provider)
	if err != nil {
		return err
	}
	idx := -1
	for i := range rules {
		if rules[i].ID == id || (rules[i].Builtin && rules[i].Name == id) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("rule %q not found for %s", id, provider)
	}
	before := rules[idx]
	after := before
	after.Action = action
	rules[idx] = after
	if err := s.writeRules(provider, rules); err != nil {
		return err
	}
	return s.writeRuleAudit(provider, RuleAuditEntry{
		Action:   "update",
		Actor:    actor,
		Provider: provider,
		RuleID:   after.ID,
		RuleName: after.Name,
		Before:   before,
		After:    after,
	})
}

func (s *server) testRule(provider, id string, r *http.Request) (*RuleTestResult, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	input := r.PostForm.Get("test_input")
	rule, err := s.ruleForTest(provider, id)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(rule.Pattern)
	if err != nil {
		return &RuleTestResult{Input: input, Error: err.Error()}, nil
	}
	found := re.FindAllString(input, 20)
	return &RuleTestResult{
		Input:      input,
		Count:      len(found),
		Matches:    found,
		ResultHTML: highlightedMatches(input, re),
	}, nil
}

func (s *server) ruleForTest(provider, id string) (store.Rule, error) {
	if provider == "all" {
		providers, err := s.builtinRuleProviders(id)
		if err != nil {
			return store.Rule{}, err
		}
		for _, provider := range providers {
			_, rules, err := s.readRules(provider)
			if err != nil {
				return store.Rule{}, err
			}
			for _, rule := range rules {
				if rule.Builtin && rule.Name == id {
					return rule, nil
				}
			}
		}
		return store.Rule{}, fmt.Errorf("built-in rule %q not found", id)
	}
	_, rules, err := s.readRules(provider)
	if err != nil {
		return store.Rule{}, err
	}
	for _, rule := range rules {
		if rule.ID == id || (rule.Builtin && rule.Name == id) {
			return rule, nil
		}
	}
	return store.Rule{}, fmt.Errorf("rule not found")
}

func defaultRuleDraft(providers []string) RuleDraft {
	draft := RuleDraft{
		Severity: "warn",
		Action:   "log",
		Enabled:  "true",
	}
	if len(providers) > 0 {
		draft.Provider = providers[0]
	}
	return draft
}

func ruleDraftFromForm(r *http.Request) RuleDraft {
	return RuleDraft{
		Provider:    strings.TrimSpace(r.PostForm.Get("provider")),
		Name:        strings.TrimSpace(r.PostForm.Get("name")),
		Pattern:     strings.TrimSpace(r.PostForm.Get("pattern")),
		Severity:    fallback(strings.TrimSpace(r.PostForm.Get("severity")), "warn"),
		Action:      fallback(strings.TrimSpace(r.PostForm.Get("action")), "log"),
		Description: strings.TrimSpace(r.PostForm.Get("description")),
		Enabled:     fallback(strings.TrimSpace(r.PostForm.Get("enabled")), "true"),
		TestInput:   r.PostForm.Get("test_input"),
	}
}

func testDraftRule(draft RuleDraft) (*RuleTestResult, error) {
	if err := validatePattern(draft.Pattern); err != nil {
		return &RuleTestResult{Input: draft.TestInput, Error: err.Error()}, nil
	}
	re, err := regexp.Compile(draft.Pattern)
	if err != nil {
		return &RuleTestResult{Input: draft.TestInput, Error: err.Error()}, nil
	}
	found := re.FindAllString(draft.TestInput, 20)
	return &RuleTestResult{
		Input:      draft.TestInput,
		Count:      len(found),
		Matches:    found,
		ResultHTML: highlightedMatches(draft.TestInput, re),
	}, nil
}

func ruleFromForm(r *http.Request, custom bool) (store.Rule, string, error) {
	if err := r.ParseForm(); err != nil {
		return store.Rule{}, "", err
	}
	provider := strings.TrimSpace(r.PostForm.Get("provider"))
	if provider == "" {
		return store.Rule{}, "", fmt.Errorf("provider is required")
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if name == "" {
		return store.Rule{}, "", fmt.Errorf("rule name is required")
	}
	pattern := strings.TrimSpace(r.PostForm.Get("pattern"))
	if err := validatePattern(pattern); err != nil {
		return store.Rule{}, "", err
	}
	severity, err := cleanSeverity(r.PostForm.Get("severity"))
	if err != nil {
		return store.Rule{}, "", err
	}
	action, err := cleanAction(r.PostForm.Get("action"))
	if err != nil {
		return store.Rule{}, "", err
	}
	return store.Rule{
		ID:          newToken(),
		Name:        name,
		Pattern:     pattern,
		Severity:    severity,
		Action:      action,
		Description: strings.TrimSpace(r.PostForm.Get("description")),
		Enabled:     r.PostForm.Get("enabled") != "false",
		Builtin:     !custom,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}, provider, nil
}

func validatePattern(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("pattern is required")
	}
	if len(pattern) > 4096 {
		return fmt.Errorf("pattern is too long")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("pattern does not compile: %w", err)
	}
	return nil
}

func cleanSeverity(severity string) (string, error) {
	severity = strings.ToLower(strings.TrimSpace(severity))
	switch severity {
	case "critical", "high", "medium", "warn", "low", "info":
		return severity, nil
	default:
		return "", fmt.Errorf("severity must be critical, high, medium, warn, low, or info")
	}
}

func cleanSeverityUpdate(severity string) (value string, preserve bool, err error) {
	severity = strings.ToLower(strings.TrimSpace(severity))
	if severity == "mixed" {
		return "", true, nil
	}
	value, err = cleanSeverity(severity)
	return value, false, err
}

func cleanAction(action string) (string, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "log", "block", "redact":
		return action, nil
	default:
		return "", fmt.Errorf("action must be log, block, or redact")
	}
}

func cleanActionUpdate(action string) (value string, preserve bool, err error) {
	action = strings.ToLower(strings.TrimSpace(action))
	if action == "mixed" {
		return "", true, nil
	}
	value, err = cleanAction(action)
	return value, false, err
}

func cleanEnabledUpdate(enabled string) (value bool, preserve bool, err error) {
	switch strings.ToLower(strings.TrimSpace(enabled)) {
	case "mixed":
		return false, true, nil
	case "true", "enabled":
		return true, false, nil
	case "false", "disabled":
		return false, false, nil
	default:
		return false, false, fmt.Errorf("enabled must be true or false")
	}
}
