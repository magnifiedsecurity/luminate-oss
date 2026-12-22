package dashboard

import (
	"net/url"
	"path/filepath"
	"sort"
	"time"

	"luminate/internal/store"
)

func (s *server) loadSnapshot() Snapshot {
	var snap Snapshot
	snap.GeneratedAt = time.Now().UTC().Format(time.RFC3339)

	ruleSeen := map[string]bool{}
	providerSeen := map[string]bool{}
	for _, ref := range s.opts.Stores {
		providerSeen[ref.Name] = true
		var reviews []FindingReview
		if err := readJSON(filepath.Join(ref.Path, "finding_reviews.json"), &reviews); err != nil {
			snap.Errors = append(snap.Errors, err.Error())
		}
		reviewsByFinding := make(map[string]FindingReview, len(reviews))
		for _, review := range reviews {
			reviewsByFinding[review.FindingID] = review
		}

		var rules []store.Rule
		if err := readJSON(filepath.Join(ref.Path, "rules.json"), &rules); err != nil {
			snap.Errors = append(snap.Errors, err.Error())
		}
		for _, r := range rules {
			snap.RuleRows = append(snap.RuleRows, newRuleRow(ref.Name, r))
			if r.Name != "" && !ruleSeen[r.Name] {
				ruleSeen[r.Name] = true
				snap.Rules = append(snap.Rules, r.Name)
			}
		}

		findings, requests, trafficErr := store.LoadTraffic(ref.Path)
		if trafficErr != nil {
			snap.Errors = append(snap.Errors, trafficErr.Error())
		}
		for _, f := range findings {
			row := newFindingRow(ref.Name, f)
			if review, ok := reviewsByFinding[f.ID]; ok {
				row.ReviewStatus = review.Status
				row.ReviewedAt = displayTime(parseTime(review.ReviewedAt), review.ReviewedAt)
				row.ReviewedBy = review.ReviewedBy
			}
			snap.Findings = append(snap.Findings, row)
		}

		for _, req := range requests {
			snap.Requests = append(snap.Requests, newRequestRow(ref.Name, req))
		}
	}
	for p := range providerSeen {
		snap.Providers = append(snap.Providers, p)
	}
	sort.Strings(snap.Providers)
	sort.Strings(snap.Rules)
	sort.Slice(snap.Findings, func(i, j int) bool { return snap.Findings[i].SortTime.After(snap.Findings[j].SortTime) })
	sort.Slice(snap.Requests, func(i, j int) bool { return snap.Requests[i].SortTime.After(snap.Requests[j].SortTime) })
	sort.Slice(snap.RuleRows, func(i, j int) bool {
		if snap.RuleRows[i].Provider == snap.RuleRows[j].Provider {
			return snap.RuleRows[i].Name < snap.RuleRows[j].Name
		}
		return snap.RuleRows[i].Provider < snap.RuleRows[j].Provider
	})
	linkFindingsAndRequests(&snap)
	snap.Sessions = buildSessions(snap.Requests)

	snap.RecentFindings = limitFindings(snap.Findings, 8)
	snap.RecentRequests = limitRequests(snap.Requests, 8)
	snap.RecentSessions = limitSessions(snap.Sessions, 8)
	snap.Stats = buildStats(snap.Findings, snap.Requests)
	snap.Stats.TotalSessions = len(snap.Sessions)
	snap.Stats.TotalBytesText = bytesText(snap.Stats.TotalBytes)
	snap.Stats.FindingRate = ratioPercent(snap.Stats.RequestsWithHit, snap.Stats.TotalRequests)
	snap.Stats.BlockRate = ratioPercent(snap.Stats.BlockedRequests, snap.Stats.TotalRequests)
	buildFindingQuality(&snap)
	snap.SeverityBars = severityBars(mapCounts(snap.Findings, func(f FindingRow) string { return f.EffectiveSeverity }))
	snap.ActionBars = countBars(mapCounts(snap.Findings, func(f FindingRow) string { return f.Action }), "action", "action")
	snap.ProviderBars = countBars(mapCounts(snap.Findings, func(f FindingRow) string { return f.Provider }), "provider", "provider")
	snap.TopRules = topBars(mapCounts(snap.Findings, func(f FindingRow) string { return f.RuleName }), 10, "rule", "rule")
	snap.ConfidenceBars = countBars(mapCounts(snap.Findings, func(f FindingRow) string { return f.Confidence }), "confidence", "confidence")
	snap.CategoryBars = countBars(mapCounts(snap.Findings, func(f FindingRow) string { return f.Category }), "category", "category")
	snap.Timeline = timelineBars(snap.Findings, 14)
	return snap
}

func linkFindingsAndRequests(snap *Snapshot) {
	reqByProviderID := map[string]int{}
	for i := range snap.Requests {
		req := &snap.Requests[i]
		reqByProviderID[req.Provider+"\x00"+req.ID] = i
	}

	for i := range snap.Findings {
		f := &snap.Findings[i]
		if f.RequestID != "" {
			if idx, ok := reqByProviderID[f.Provider+"\x00"+f.RequestID]; ok {
				f.RequestURL = requestFindingURL(snap.Requests[idx].ID, f.ID)
				f.RequestLinked = true
				snap.Requests[idx].Findings = append(snap.Requests[idx].Findings, *f)
				continue
			}
		}
		if idx, ok := bestRequestForFinding(*f, snap.Requests); ok {
			f.RequestID = snap.Requests[idx].ID
			f.RequestURL = requestFindingURL(snap.Requests[idx].ID, f.ID)
			f.RequestLinked = true
			snap.Requests[idx].Findings = append(snap.Requests[idx].Findings, *f)
		}
	}
	for i := range snap.Requests {
		req := &snap.Requests[i]
		stored := len(req.Findings)
		if req.StoredFindingCount == 0 && stored > 0 {
			req.StoredFindingCount = stored
		}
		if req.FindingCount > req.StoredFindingCount && req.DuplicateFindingCount == 0 {
			req.DuplicateFindingCount = req.FindingCount - req.StoredFindingCount
		}
	}
}

func sessionURL(provider, sessionID string) string {
	if sessionID == "" {
		return ""
	}
	q := url.Values{}
	q.Set("provider", provider)
	q.Set("id", sessionID)
	return "/sessions?" + q.Encode()
}

func buildSessions(requests []RequestRow) []SessionRow {
	groups, ids := combinedSessionGroups(requests)
	for i := range requests {
		requests[i].SessionID = ids[groups[i]]
		requests[i].SessionURL = sessionURL(requests[i].Provider, requests[i].SessionID)
	}
	var sessions []SessionRow
	indexes := map[string]int{}
	for i, req := range requests {
		key := groups[i]
		idx, ok := indexes[key]
		if !ok {
			idx = len(sessions)
			indexes[key] = idx
			sessionURLValue := sessionURL(req.Provider, ids[key])
			traceURLValue := ""
			if sessionURLValue != "" {
				traceURLValue = sessionURLValue + "&view=trace"
			}
			sessions = append(sessions, SessionRow{
				Provider:    req.Provider,
				ID:          ids[key],
				URL:         sessionURLValue,
				TraceURL:    traceURLValue,
				DisplayTime: req.DisplayTime,
				SortTime:    req.SortTime,
				StatusClass: "clean",
			})
		}
		session := &sessions[idx]
		session.InspectionCount++
		session.Inspections = append(session.Inspections, req)
		session.DataSize += req.DataSize
		session.Findings = append(session.Findings, req.Findings...)
		if req.SortTime.After(session.SortTime) {
			session.SortTime = req.SortTime
			session.DisplayTime = req.DisplayTime
		}
		if req.Direction == "request" && !session.HasRequestPreview {
			session.ShortPreview = req.ShortPreview
			session.HasRequestPreview = true
		} else if session.ShortPreview == "" {
			session.ShortPreview = req.ShortPreview
		}
		session.Model = mergedModel(session.Model, req.Model)
		if req.Blocked {
			session.Blocked = true
		}
	}
	for i := range sessions {
		session := &sessions[i]
		session.Transactions = buildTransactions(session.Inspections)
		session.TransactionCount = len(session.Transactions)
		session.FindingCount = len(session.Findings)
		session.DataSizeText = bytesText(session.DataSize)
		session.StatusClass = aggregateStatus(session.Blocked, session.FindingCount)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].SortTime.After(sessions[j].SortTime) })
	return sessions
}

// combinedSessionGroups joins provider turns linked by previous_response_id.
// The linkage is derived from persisted request/response metadata, so sessions
// remain combined after a gateway or dashboard restart. Explicit session IDs
// continue to join transactions directly.
func combinedSessionGroups(requests []RequestRow) ([]string, map[string]string) {
	type unionFind struct{ parent map[string]string }
	uf := unionFind{parent: make(map[string]string)}
	add := func(key string) {
		if _, ok := uf.parent[key]; !ok {
			uf.parent[key] = key
		}
	}
	var find func(string) string
	find = func(key string) string {
		parent := uf.parent[key]
		if parent != key {
			uf.parent[key] = find(parent)
		}
		return uf.parent[key]
	}
	join := func(left, right string) {
		add(left)
		add(right)
		left, right = find(left), find(right)
		if left != right {
			uf.parent[right] = left
		}
	}
	nodeFor := func(req RequestRow) string {
		id := req.TransactionID
		if id == "" {
			id = req.ID
		}
		return req.Provider + "\x00txn\x00" + id
	}

	responseOwners := make(map[string]string)
	sessionOwners := make(map[string]string)
	for _, req := range requests {
		node := nodeFor(req)
		add(node)
		if req.SessionID != "" {
			key := req.Provider + "\x00session\x00" + req.SessionID
			if owner := sessionOwners[key]; owner != "" {
				join(node, owner)
			} else {
				sessionOwners[key] = node
			}
		}
		if req.ResponseID != "" {
			responseOwners[req.Provider+"\x00"+req.ResponseID] = node
		}
	}
	for _, req := range requests {
		if req.ParentResponseID == "" {
			continue
		}
		if parent := responseOwners[req.Provider+"\x00"+req.ParentResponseID]; parent != "" {
			join(nodeFor(req), parent)
		}
	}

	groups := make([]string, len(requests))
	ids := make(map[string]string)
	oldest := make(map[string]time.Time)
	for i, req := range requests {
		root := find(nodeFor(req))
		groups[i] = root
		id := req.SessionID
		if id == "" {
			id = req.TransactionID
		}
		if id == "" {
			id = req.ID
		}
		when, seen := oldest[root]
		if !seen || req.SortTime.Before(when) {
			oldest[root] = req.SortTime
			ids[root] = id
		}
	}
	return groups, ids
}

func buildTransactions(requests []RequestRow) []TransactionRow {
	var transactions []TransactionRow
	indexes := map[string]int{}
	for _, req := range requests {
		id := req.TransactionID
		if id == "" {
			id = req.ID
		}
		idx, ok := indexes[id]
		if !ok {
			idx = len(transactions)
			indexes[id] = idx
			transactions = append(transactions, TransactionRow{
				ID:          id,
				DisplayTime: req.DisplayTime,
				SortTime:    req.SortTime,
				StatusClass: "clean",
			})
		}
		txn := &transactions[idx]
		txn.Inspections = append(txn.Inspections, req)
		txn.Findings = append(txn.Findings, req.Findings...)
		txn.Model = mergedModel(txn.Model, req.Model)
		if req.Blocked {
			txn.Blocked = true
		}
	}
	for i := range transactions {
		txn := &transactions[i]
		sort.SliceStable(txn.Inspections, func(i, j int) bool {
			left, right := txn.Inspections[i], txn.Inspections[j]
			if left.Direction != right.Direction {
				return left.Direction == "request"
			}
			return left.SortTime.Before(right.SortTime)
		})
		txn.FindingCount = len(txn.Findings)
		totalBytes := 0
		for _, req := range txn.Inspections {
			totalBytes += req.DataSize
		}
		txn.DataSizeText = bytesText(totalBytes)
		txn.StatusClass = aggregateStatus(txn.Blocked, txn.FindingCount)
	}
	sort.Slice(transactions, func(i, j int) bool { return transactions[i].SortTime.After(transactions[j].SortTime) })
	return transactions
}

func mergedModel(current, next string) string {
	if current == "" {
		return next
	}
	if next == "" || current == next {
		return current
	}
	return "multiple"
}

func aggregateStatus(blocked bool, findingCount int) string {
	if blocked {
		return "blocked"
	}
	if findingCount > 0 {
		return "flagged"
	}
	return "clean"
}

func bestRequestForFinding(f FindingRow, requests []RequestRow) (int, bool) {
	bestIdx := -1
	bestDelta := time.Duration(1<<63 - 1)
	for i, req := range requests {
		if req.Provider != f.Provider || req.Source != f.Source {
			continue
		}
		if !f.SortTime.IsZero() && !req.SortTime.IsZero() {
			d := f.SortTime.Sub(req.SortTime)
			if d < 0 {
				d = -d
			}
			if d > 5*time.Second {
				continue
			}
			if d < bestDelta {
				bestDelta = d
				bestIdx = i
			}
			continue
		}
		if bestIdx == -1 {
			bestIdx = i
		}
	}
	return bestIdx, bestIdx >= 0
}
