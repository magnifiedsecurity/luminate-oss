package dashboard

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"luminate/internal/store"
)

func hasFindingEvidence(f store.Finding) bool {
	return f.EvidenceBefore != "" || f.EvidenceMatch != "" || f.EvidenceAfter != ""
}

func newFindingRow(provider string, f store.Finding) FindingRow {
	t := parseTime(f.CreatedAt)
	flow, endpoint := sourcePresentation(f.Source, "", "")
	return FindingRow{
		Attribution:            f.Attribution,
		Provider:               provider,
		ID:                     f.ID,
		RequestID:              f.RequestID,
		RuleID:                 f.RuleID,
		RuleName:               f.RuleName,
		Severity:               f.Severity,
		EffectiveSeverity:      effectiveSeverity(f.Severity, fallback(f.Confidence, "medium")),
		Action:                 f.Action,
		Snippet:                f.Snippet,
		EvidenceBefore:         f.EvidenceBefore,
		EvidenceMatch:          f.EvidenceMatch,
		EvidenceAfter:          f.EvidenceAfter,
		EvidenceStart:          f.EvidenceStart,
		EvidenceEnd:            f.EvidenceEnd,
		EvidenceTruncated:      f.EvidenceTruncated,
		Source:                 f.Source,
		Flow:                   flow,
		Endpoint:               endpoint,
		CreatedAt:              f.CreatedAt,
		DisplayTime:            displayTime(t, f.CreatedAt),
		ShortSnippet:           truncate(f.Snippet, 260),
		ShortSource:            truncate(f.Source, 72),
		SeverityClass:          className(f.Severity),
		EffectiveSeverityClass: className(effectiveSeverity(f.Severity, fallback(f.Confidence, "medium"))),
		ActionClass:            className(f.Action),
		Confidence:             fallback(f.Confidence, "medium"),
		ConfidenceClass:        className(fallback(f.Confidence, "medium")),
		Category:               f.Category,
		Reason:                 f.Reason,
		Fingerprint:            f.Fingerprint,
		ActivityPath:           f.ActivityPath,
		ActivityRole:           f.ActivityRole,
		ActivityKind:           f.ActivityKind,
		ActivityTool:           f.ActivityTool,
		HasEvidence:            hasFindingEvidence(f),
		ReviewStatus:           "unreviewed",
		SortTime:               t,
	}
}

func newRequestRow(provider string, r store.Request) RequestRow {
	t := parseTime(r.CreatedAt)
	sessionID := r.SessionID
	if sessionID == "" {
		sessionID = r.TransactionID
	}
	if sessionID == "" {
		sessionID = r.ID
	}
	status := "clean"
	if r.Blocked {
		status = "blocked"
	} else if r.FindingCount > 0 {
		status = "flagged"
	}
	direction, endpoint := sourcePresentation(r.Source, r.Direction, r.Endpoint)
	row := RequestRow{
		Attribution:           r.Attribution,
		Sequence:              r.Sequence,
		Provider:              provider,
		ID:                    r.ID,
		Source:                r.Source,
		TransactionID:         r.TransactionID,
		SessionID:             sessionID,
		SessionURL:            sessionURL(provider, sessionID, r.Scope()),
		ParentResponseID:      r.ParentResponseID,
		ResponseID:            r.ResponseID,
		Direction:             strings.ToLower(direction),
		Endpoint:              endpoint,
		Model:                 r.Model,
		ContentType:           r.ContentType,
		Format:                r.Format,
		Streamed:              r.Streamed,
		InspectionTruncated:   r.InspectionTruncated,
		DataSize:              r.DataSize,
		DataSizeText:          bytesText(r.DataSize),
		DataPreview:           r.DataPreview,
		Truncated:             r.Truncated,
		FindingCount:          r.FindingCount,
		StoredFindingCount:    r.StoredFindingCount,
		DuplicateFindingCount: r.DuplicateFindingCount,
		Blocked:               r.Blocked,
		CreatedAt:             r.CreatedAt,
		DisplayTime:           displayTime(t, r.CreatedAt),
		ShortSource:           truncate(r.Source, 72),
		StatusClass:           status,
		SortTime:              t,
	}
	row.ShortPreview = previewSummary(row)
	return row
}

func newRuleRow(provider string, r store.Rule) RuleRow {
	t := parseTime(r.CreatedAt)
	kind := "custom"
	if r.Builtin {
		kind = "builtin"
	}
	return RuleRow{
		Provider:         provider,
		ID:               r.ID,
		Name:             r.Name,
		Pattern:          r.Pattern,
		Severity:         r.Severity,
		Action:           r.Action,
		Description:      r.Description,
		Enabled:          r.Enabled,
		Builtin:          r.Builtin,
		CreatedAt:        r.CreatedAt,
		DisplayTime:      displayTime(t, r.CreatedAt),
		ShortPattern:     truncate(r.Pattern, 100),
		ShortDescription: truncate(r.Description, 120),
		SeverityClass:    className(r.Severity),
		ActionClass:      className(r.Action),
		Kind:             kind,
		ProviderCount:    1,
	}
}

func groupRuleRows(rows []RuleRow) []RuleRow {
	groups := map[string]int{}
	var out []RuleRow
	for _, row := range rows {
		if !row.Builtin {
			out = append(out, row)
			continue
		}
		key := row.Name + "\x00" + row.Pattern
		index, ok := groups[key]
		if !ok {
			groups[key] = len(out)
			out = append(out, row)
			continue
		}
		group := &out[index]
		if !group.ApplyAll {
			group.Provider = "all"
			group.ID = row.Name
			group.ApplyAll = true
		}
		group.ProviderCount++
		if group.Enabled != row.Enabled {
			group.EnabledMixed = true
		}
		if group.Severity != row.Severity {
			group.SeverityMixed = true
			group.Severity = "mixed"
			group.SeverityClass = "unknown"
		}
		if group.Action != row.Action {
			group.ActionMixed = true
			group.Action = "mixed"
			group.ActionClass = "unknown"
		}
	}
	return out
}

func buildStats(findings []FindingRow, requests []RequestRow) Stats {
	var s Stats
	s.TotalFindings = len(findings)
	s.TotalRequests = len(requests)
	for _, f := range findings {
		switch f.EffectiveSeverity {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		case "warn":
			s.Warn++
		case "info":
			s.Info++
		}
		if f.Action == "block" {
			s.BlockFindings++
		}
		switch f.Confidence {
		case "high":
			s.HighConfidence++
		case "low":
			s.LowConfidence++
		default:
			s.MediumConfidence++
		}
	}
	for _, r := range requests {
		s.TotalBytes += r.DataSize
		if r.Blocked {
			s.BlockedRequests++
		}
		if r.FindingCount > 0 {
			s.RequestsWithHit++
		}
	}
	return s
}

func buildFindingQuality(snap *Snapshot) {
	type ruleQuality struct {
		total        int
		candidates   int
		fingerprints map[string]bool
	}
	unique := make(map[string]bool, len(snap.Findings))
	falsePositiveSignals := make(map[string]bool)
	confirmedSignals := make(map[string]bool)
	rules := make(map[string]*ruleQuality)
	for i, finding := range snap.Findings {
		key := finding.Provider + "\x00" + finding.Fingerprint
		if finding.Fingerprint == "" {
			key = fmt.Sprintf("%s\x00%s\x00%d", finding.Provider, finding.ID, i)
		}
		unique[key] = true
		candidate := finding.Confidence == "medium" || finding.Confidence == "low"
		if candidate {
			snap.Stats.ReviewCandidates++
		}
		switch finding.ReviewStatus {
		case "confirmed":
			snap.Stats.ReviewedFindings++
			snap.Stats.ConfirmedFindings++
			if finding.Fingerprint != "" {
				confirmedSignals[key] = true
			}
		case "false_positive":
			snap.Stats.ReviewedFindings++
			snap.Stats.FalsePositives++
			if finding.Fingerprint != "" && finding.Action == "log" {
				falsePositiveSignals[key] = true
			}
		}
		ruleName := fallback(finding.RuleName, "unknown")
		quality := rules[ruleName]
		if quality == nil {
			quality = &ruleQuality{fingerprints: make(map[string]bool)}
			rules[ruleName] = quality
		}
		quality.total++
		quality.fingerprints[key] = true
		if candidate {
			quality.candidates++
		}
	}
	snap.Stats.UniqueSignals = len(unique)
	snap.Stats.RepeatedFindings = len(snap.Findings) - len(unique)
	snap.Stats.RepeatRate = ratioPercent(snap.Stats.RepeatedFindings, len(snap.Findings))
	snap.Stats.CandidateRate = ratioPercent(snap.Stats.ReviewCandidates, len(snap.Findings))
	snap.Stats.FalsePositiveRate = ratioPercent(snap.Stats.FalsePositives, snap.Stats.ReviewedFindings)
	snap.Stats.ReviewCoverage = ratioPercent(snap.Stats.ReviewedFindings, len(snap.Findings))
	for key := range falsePositiveSignals {
		if !confirmedSignals[key] {
			snap.Stats.LearnedSignals++
		}
	}
	for ruleName, quality := range rules {
		repeated := quality.total - len(quality.fingerprints)
		snap.NoisyRules = append(snap.NoisyRules, NoiseRow{
			RuleName:         ruleName,
			Total:            quality.total,
			UniqueSignals:    len(quality.fingerprints),
			Repeated:         repeated,
			RepeatRate:       ratioPercent(repeated, quality.total),
			ReviewCandidates: quality.candidates,
			CandidateRate:    ratioPercent(quality.candidates, quality.total),
			URL:              findingsFilterURL("rule", ruleName),
		})
	}
	sort.Slice(snap.NoisyRules, func(i, j int) bool {
		if snap.NoisyRules[i].Repeated == snap.NoisyRules[j].Repeated {
			return snap.NoisyRules[i].Total > snap.NoisyRules[j].Total
		}
		return snap.NoisyRules[i].Repeated > snap.NoisyRules[j].Repeated
	})
	if len(snap.NoisyRules) > 8 {
		snap.NoisyRules = snap.NoisyRules[:8]
	}
}

func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func effectiveSeverity(severity, confidence string) string {
	severity = strings.ToLower(strings.TrimSpace(severity))
	confidence = strings.ToLower(strings.TrimSpace(confidence))
	if confidence == "low" {
		return "low"
	}
	switch severity {
	case "critical":
		if confidence == "high" {
			return "critical"
		}
		return "high"
	case "warn":
		if confidence == "high" {
			return "medium"
		}
		return "warn"
	case "info":
		if confidence == "high" {
			return "medium"
		}
		return "low"
	default:
		switch confidence {
		case "high":
			return "medium"
		case "medium":
			return "warn"
		default:
			return "low"
		}
	}
}

func requestFindingURL(requestID, findingID string) string {
	if requestID == "" {
		return ""
	}
	if findingID == "" {
		return "/requests/" + url.PathEscape(requestID)
	}
	q := url.Values{}
	q.Set("finding", findingID)
	return "/requests/" + url.PathEscape(requestID) + "?" + q.Encode() + "#finding-evidence"
}

func sourcePresentation(source, direction, endpoint string) (string, string) {
	direction = strings.ToLower(strings.TrimSpace(direction))
	endpoint = strings.TrimSpace(endpoint)
	if strings.HasPrefix(source, "proxy:req:") {
		if direction == "" {
			direction = "request"
		}
		if endpoint == "" {
			endpoint = strings.TrimPrefix(source, "proxy:req:")
		}
	} else if strings.HasPrefix(source, "proxy:resp:") {
		if direction == "" {
			direction = "response"
		}
		if endpoint == "" {
			endpoint = strings.TrimPrefix(source, "proxy:resp:")
		}
	}
	flow := "Inspection"
	switch direction {
	case "request":
		flow = "Request"
	case "response":
		flow = "Response"
	}
	if endpoint == "" {
		endpoint = "Unknown endpoint"
	}
	return flow, endpoint
}

func filtersFromQuery(r *http.Request) Filters {
	q := r.URL.Query()
	return Filters{
		Severity:   strings.TrimSpace(q.Get("severity")),
		Action:     strings.TrimSpace(q.Get("action")),
		Provider:   strings.TrimSpace(q.Get("provider")),
		Rule:       strings.TrimSpace(q.Get("rule")),
		Confidence: strings.TrimSpace(q.Get("confidence")),
		Category:   strings.TrimSpace(q.Get("category")),
		Review:     strings.TrimSpace(q.Get("review")),
		Query:      strings.TrimSpace(q.Get("q")),
		Blocked:    strings.TrimSpace(q.Get("blocked")),
	}
}

// Explicit attribution filters must never match a user-supplied prompt or session ID.
func matchesTrafficQuery(q string, actor store.Attribution, text string) bool {
	if id, ok := strings.CutPrefix(q, "token:"); ok {
		return id != "" && strings.EqualFold(actor.TokenID, id)
	}
	if user, ok := strings.CutPrefix(q, "user:"); ok {
		return user != "" && actor.GatewayUser == user
	}
	return strings.Contains(strings.ToLower(actor.GatewayUser+" "+actor.TokenID+" "+text), q)
}

func trafficQuery(query string) string {
	// Identity subjects are case-sensitive. Free text and public token IDs are not.
	if strings.HasPrefix(query, "user:") {
		return query
	}
	return strings.ToLower(query)
}

func filterFindings(rows []FindingRow, f Filters) []FindingRow {
	var out []FindingRow
	q := trafficQuery(f.Query)
	for _, row := range rows {
		if f.Severity != "" && row.EffectiveSeverity != f.Severity {
			continue
		}
		if f.Action != "" && row.Action != f.Action {
			continue
		}
		if f.Provider != "" && row.Provider != f.Provider {
			continue
		}
		if f.Rule != "" && row.RuleName != f.Rule {
			continue
		}
		if f.Confidence != "" && row.Confidence != f.Confidence {
			continue
		}
		if f.Category != "" && row.Category != f.Category {
			continue
		}
		if f.Review != "" && row.ReviewStatus != f.Review {
			continue
		}
		if q != "" && !matchesTrafficQuery(q, row.Attribution, row.RuleName+" "+row.Source+" "+row.Snippet) {
			continue
		}
		out = append(out, row)
		if len(out) == 500 {
			break
		}
	}
	return out
}

func filterSessions(rows []SessionRow, f Filters) []SessionRow {
	var out []SessionRow
	q := trafficQuery(f.Query)
	for _, row := range rows {
		if f.Provider != "" && row.Provider != f.Provider {
			continue
		}
		if f.Blocked == "true" && !row.Blocked {
			continue
		}
		if f.Blocked == "false" && row.Blocked {
			continue
		}
		if q != "" && !matchesTrafficQuery(q, row.Attribution, row.ID+" "+row.Model+" "+row.ShortPreview) {
			continue
		}
		out = append(out, row)
		if len(out) == 500 {
			break
		}
	}
	return out
}

func filterRules(rows []RuleRow, f Filters) []RuleRow {
	var out []RuleRow
	q := strings.ToLower(f.Query)
	for _, row := range rows {
		if f.Provider != "" && row.Provider != f.Provider && !row.ApplyAll {
			continue
		}
		if f.Severity != "" && row.Severity != f.Severity {
			continue
		}
		if f.Action != "" && row.Action != f.Action {
			continue
		}
		if f.Rule != "" {
			switch f.Rule {
			case "enabled":
				if !row.Enabled {
					continue
				}
			case "disabled":
				if row.Enabled {
					continue
				}
			case "builtin":
				if !row.Builtin {
					continue
				}
			case "custom":
				if row.Builtin {
					continue
				}
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(row.Name+" "+row.Description+" "+row.Pattern), q) {
			continue
		}
		out = append(out, row)
		if len(out) == 500 {
			break
		}
	}
	return out
}

func limitFindings(rows []FindingRow, n int) []FindingRow {
	if len(rows) <= n {
		return rows
	}
	return rows[:n]
}

func limitRequests(rows []RequestRow, n int) []RequestRow {
	if len(rows) <= n {
		return rows
	}
	return rows[:n]
}

func limitSessions(rows []SessionRow, n int) []SessionRow {
	if len(rows) <= n {
		return rows
	}
	return rows[:n]
}

func mapCounts(rows []FindingRow, key func(FindingRow) string) map[string]int {
	counts := map[string]int{}
	for _, row := range rows {
		k := key(row)
		if k == "" {
			k = "unknown"
		}
		counts[k]++
	}
	return counts
}

func countBars(counts map[string]int, kind, filter string) []Bar {
	var bars []Bar
	max := 0
	for _, v := range counts {
		if v > max {
			max = v
		}
	}
	for label, count := range counts {
		bars = append(bars, Bar{
			Label:   label,
			Count:   count,
			Percent: percent(count, max),
			Class:   kind + "-" + className(label),
			URL:     findingsFilterURL(filter, label),
		})
	}
	sort.Slice(bars, func(i, j int) bool {
		if bars[i].Count == bars[j].Count {
			return bars[i].Label < bars[j].Label
		}
		return bars[i].Count > bars[j].Count
	})
	assignDistribution(bars)
	return bars
}

func severityBars(counts map[string]int) []Bar {
	labels := []string{"critical", "high", "medium", "warn", "low"}
	max := 0
	for _, label := range labels {
		if counts[label] > max {
			max = counts[label]
		}
	}
	bars := make([]Bar, 0, len(labels))
	for _, label := range labels {
		count := counts[label]
		bars = append(bars, Bar{
			Label:   label,
			Count:   count,
			Percent: percent(count, max),
			Class:   "severity-" + className(label),
			URL:     findingsFilterURL("severity", label),
		})
	}
	assignDistribution(bars)
	return bars
}

func assignDistribution(bars []Bar) {
	total := 0
	for _, bar := range bars {
		total += bar.Count
	}
	if total == 0 {
		return
	}
	offset := 0.0
	for i := range bars {
		share := float64(bars[i].Count) * 100 / float64(total)
		bars[i].Share = share
		bars[i].ShareText = fmt.Sprintf("%.0f%%", share)
		bars[i].DashRemainder = 100 - share
		bars[i].Offset = offset
		bars[i].ChartClass = fmt.Sprintf("chart-color-%d", i%8)
		offset += share
	}
}

func topBars(counts map[string]int, limit int, kind, filter string) []Bar {
	bars := countBars(counts, kind, filter)
	if len(bars) > limit {
		return bars[:limit]
	}
	return bars
}

func findingsFilterURL(key, value string) string {
	if key == "" || value == "" {
		return ""
	}
	q := url.Values{}
	q.Set(key, value)
	return "/findings?" + q.Encode()
}

func timelineBars(findings []FindingRow, days int) []Bar {
	now := time.Now().UTC()
	counts := make([]int, days)
	labels := make([]string, days)
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
	for i := 0; i < days; i++ {
		labels[i] = start.AddDate(0, 0, i).Format("Jan 02")
	}
	for _, f := range findings {
		if f.SortTime.IsZero() {
			continue
		}
		d := time.Date(f.SortTime.Year(), f.SortTime.Month(), f.SortTime.Day(), 0, 0, 0, 0, time.UTC)
		idx := int(d.Sub(start).Hours() / 24)
		if idx >= 0 && idx < days {
			counts[idx]++
		}
	}
	max := 0
	for _, count := range counts {
		if count > max {
			max = count
		}
	}
	var bars []Bar
	for i, count := range counts {
		bars = append(bars, Bar{Label: labels[i], Count: count, Percent: percent(count, max), Class: "timeline"})
	}
	return bars
}
