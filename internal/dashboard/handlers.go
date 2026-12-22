package dashboard

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/assets/dashboard.js", handleDashboardScript)
	mux.HandleFunc("/", s.handleDashboard)
	mux.HandleFunc("/findings", s.handleFindings)
	mux.HandleFunc("/findings/bulk", adminOnly(s.handleFindingsBulk))
	mux.HandleFunc("/findings/", s.handleFindingDetail)
	mux.HandleFunc("/requests", s.handleRequests)
	mux.HandleFunc("/requests/", s.handleRequestDetail)
	mux.HandleFunc("/sessions", s.handleSessionDetail)
	mux.HandleFunc("/rules", adminOnly(s.handleRules))
	mux.HandleFunc("/rules/bulk", adminOnly(s.handleRulesBulk))
	mux.HandleFunc("/rules/new", adminOnly(s.handleRuleNew))
	mux.HandleFunc("/rules/", adminOnly(s.handleRuleDetail))
	mux.HandleFunc("/api/summary", s.handleSummaryAPI)
	mux.HandleFunc("/users", adminOnly(s.handleUsers))
	mux.HandleFunc("/tokens", s.handleTokens)
	return mux
}

func handleDashboardScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write([]byte(dashboardScript))
}

func (s *server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	s.render(w, r, "dashboard", pageData{
		Title:  "Dashboard",
		Users:  snap.Users[:min(5, snap.UsersWithTraffic)],
		Active: "dashboard",
		Snap:   snap,
	})
}

func (s *server) handleFindings(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/findings" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	f := filtersFromQuery(r)
	rows := filterFindings(snap.Findings, f)
	s.render(w, r, "findings", pageData{
		Title:     "Findings",
		Active:    "findings",
		ReturnTo:  currentListURL(r, "/findings"),
		Snap:      snap,
		Filters:   f,
		Findings:  rows,
		Providers: snap.Providers,
		Rules:     snap.Rules,
	})
}

func (s *server) handleFindingDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/findings/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if !currentUser(r).admin {
			http.Error(w, "administrator access required", http.StatusForbidden)
			return
		}
		if !s.validCSRF(r) {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		provider := strings.TrimSpace(r.PostForm.Get("provider"))
		status := strings.TrimSpace(r.PostForm.Get("review_status"))
		returnTo := safeReturnTo(r.PostForm.Get("return_to"), "/findings/"+url.PathEscape(id), "/findings", "/requests", "/rules")
		if err := s.setFindingReview(provider, id, status, actorFromRequest(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	allowed := []string{"/findings", "/requests"}
	if currentUser(r).admin {
		allowed = append(allowed, "/rules")
	}
	returnTo, _ := validReturnTo(r.URL.Query().Get("return_to"), allowed...)
	for _, f := range snap.Findings {
		if f.ID == id {
			var related []FindingRow
			if f.RequestID != "" {
				for _, candidate := range snap.Findings {
					if candidate.Provider == f.Provider && candidate.RequestID == f.RequestID {
						related = append(related, candidate)
					}
				}
			}
			s.render(w, r, "finding_detail", pageData{
				Title:           "Finding",
				Active:          "findings",
				Snap:            snap,
				Finding:         &f,
				RelatedFindings: related,
				ReturnTo:        returnTo,
			})
			return
		}
	}
	http.NotFound(w, r)
}

// handleFindingsBulk applies one review status to every selected finding in
// one request, mirroring handleRulesBulk's selection encoding
// ("provider|id" per checkbox, deduplicated). A selection that no longer
// matches an existing finding (e.g. it aged out of the store between page
// load and submit) is skipped rather than failing the whole batch, since
// marking review status is non-destructive and easily redone.
func (s *server) handleFindingsBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.validCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	returnTo := safeReturnTo(r.PostForm.Get("return_to"), "/findings", "/findings")
	selected := r.PostForm["selected_finding"]
	if len(selected) == 0 {
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	status := strings.TrimSpace(r.PostForm.Get("bulk_action"))
	if status != "confirmed" && status != "false_positive" && status != "unreviewed" {
		http.Error(w, "bulk action must be confirmed, false_positive, or unreviewed", http.StatusBadRequest)
		return
	}
	actor := actorFromRequest(r)
	seen := make(map[string]bool, len(selected))
	for _, raw := range selected {
		provider, id, err := parseFindingSelection(raw)
		if err != nil || seen[provider+"\x00"+id] {
			continue
		}
		seen[provider+"\x00"+id] = true
		_ = s.setFindingReview(provider, id, status, actor)
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func parseFindingSelection(raw string) (provider, id string, err error) {
	parts := strings.SplitN(raw, "|", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid finding selection")
	}
	provider = strings.TrimSpace(parts[0])
	id = strings.TrimSpace(parts[1])
	if provider == "" || id == "" {
		return "", "", fmt.Errorf("invalid finding selection")
	}
	return provider, id, nil
}

func (s *server) handleRequests(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/requests" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	f := filtersFromQuery(r)
	rows := filterSessions(snap.Sessions, f)
	s.render(w, r, "requests", pageData{
		Title:     "Sessions",
		Active:    "requests",
		ReturnTo:  currentListURL(r, "/requests"),
		Snap:      snap,
		Filters:   f,
		Sessions:  rows,
		Providers: snap.Providers,
	})
}

func (s *server) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	provider := strings.TrimSpace(r.URL.Query().Get("provider"))
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if provider == "" || id == "" {
		http.NotFound(w, r)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	returnTo, _ := validReturnTo(r.URL.Query().Get("return_to"), "/requests")
	trace := strings.TrimSpace(r.URL.Query().Get("view")) == "trace"
	for _, session := range snap.Sessions {
		if session.Provider == provider && session.ID == id && session.Scope() == r.URL.Query().Get("scope") {
			if trace {
				s.render(w, r, "session_trace", pageData{
					Title:    "Session Trace",
					Active:   "requests",
					Snap:     snap,
					Session:  &session,
					Trace:    buildTrace(session),
					ReturnTo: returnTo,
				})
				return
			}
			s.render(w, r, "session_detail", pageData{
				Title:           "Session",
				Active:          "requests",
				Snap:            snap,
				Session:         &session,
				RelatedFindings: session.Findings,
				ReturnTo:        returnTo,
			})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *server) handleRequestDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/requests/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	returnTo, _ := validReturnTo(r.URL.Query().Get("return_to"), "/findings", "/requests")
	for _, req := range snap.Requests {
		if req.ID == id {
			activeFindingID := strings.TrimSpace(r.URL.Query().Get("finding"))
			active := activeFinding(req.Findings, activeFindingID)
			s.render(w, r, "request_detail", pageData{
				Title:           "Request",
				Active:          "requests",
				Snap:            snap,
				Request:         &req,
				RelatedFindings: req.Findings,
				ActiveFindingID: activeFindingID,
				ActiveFinding:   active,
				EvidenceHTML:    highlightedEvidence(active),
				PreviewHTML:     highlightedPreview(storedPreviewText(req), req.Findings, activeFindingID),
				ReturnTo:        returnTo,
			})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *server) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/rules" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	snap := s.snapshotFor(currentUser(r))
	f := filtersFromQuery(r)
	rows := filterRules(groupRuleRows(snap.RuleRows), f)
	s.render(w, r, "rules", pageData{
		Title:     "Rules",
		Active:    "rules",
		ReturnTo:  currentListURL(r, "/rules"),
		Snap:      snap,
		Filters:   f,
		RuleRows:  rows,
		Providers: snap.Providers,
	})
}

func (s *server) handleRuleNew(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.renderRuleNew(w, r, defaultRuleDraft(s.snapshotFor(currentUser(r)).Providers), nil, nil)
	case http.MethodPost:
		if !s.validCSRF(r) {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		draft := ruleDraftFromForm(r)
		if r.PostForm.Get("intent") == "test" {
			result, err := testDraftRule(draft)
			s.renderRuleNew(w, r, draft, result, err)
			return
		}
		rule, provider, err := ruleFromForm(r, true)
		if err != nil {
			s.renderRuleNew(w, r, draft, nil, err)
			return
		}
		if err := s.mutateRules(func() error {
			return s.addRule(provider, rule, actorFromRequest(r))
		}); err != nil {
			s.renderRuleNew(w, r, draft, nil, err)
			return
		}
		if provider == "all" {
			http.Redirect(w, r, "/rules?rule=custom&q="+url.QueryEscape(rule.Name), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/rules/"+url.PathEscape(provider)+"/"+url.PathEscape(rule.ID), http.StatusSeeOther)
	default:
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

func (s *server) handleRulesBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.validCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	selected := r.PostForm["selected_rule"]
	returnTo := safeReturnTo(r.PostForm.Get("return_to"), "/rules", "/rules")
	if len(selected) == 0 {
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.PostForm.Get("bulk_action")))
	if err := s.mutateRules(func() error {
		switch action {
		case "enable":
			return s.setSelectedRulesEnabled(selected, true, actorFromRequest(r))
		case "disable":
			return s.setSelectedRulesEnabled(selected, false, actorFromRequest(r))
		case "action_log":
			return s.setSelectedRulesAction(selected, "log", actorFromRequest(r))
		case "action_block":
			return s.setSelectedRulesAction(selected, "block", actorFromRequest(r))
		case "action_redact":
			return s.setSelectedRulesAction(selected, "redact", actorFromRequest(r))
		case "delete":
			return s.deleteSelectedCustomRulesOnly(selected, actorFromRequest(r))
		default:
			return errors.New("bulk action must be enable, disable, action_log, action_block, action_redact, or delete")
		}
	}); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (s *server) renderRuleNew(w http.ResponseWriter, r *http.Request, draft RuleDraft, test *RuleTestResult, formErr error) {
	snap := s.snapshotFor(currentUser(r))
	if draft.Provider == "" && len(snap.Providers) > 0 {
		draft.Provider = snap.Providers[0]
	}
	s.render(w, r, "rule_new", pageData{
		Title:      "New Rule",
		Active:     "rules",
		Snap:       snap,
		Providers:  snap.Providers,
		FormError:  errorString(formErr),
		TestResult: test,
		RuleDraft:  draft,
	})
}

func (s *server) handleRuleDetail(w http.ResponseWriter, r *http.Request) {
	provider, id, action, ok := parseRulePath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if !s.validCSRF(r) {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		returnTo, _ := validReturnTo(r.PostForm.Get("return_to"), "/rules")
		switch action {
		case "update":
			if err := s.mutateRules(func() error { return s.updateRule(provider, id, r) }); err != nil {
				s.ruleDetailError(w, r, provider, id, err, returnTo)
				return
			}
			redirectTo := safeReturnTo(returnTo, "/rules/"+url.PathEscape(provider)+"/"+url.PathEscape(id), "/rules")
			http.Redirect(w, r, redirectTo, http.StatusSeeOther)
			return
		case "test":
			result, err := s.testRule(provider, id, r)
			if err != nil {
				s.ruleDetailError(w, r, provider, id, err, returnTo)
				return
			}
			s.renderRuleDetail(w, r, provider, id, result, nil, returnTo)
			return
		case "delete":
			if err := s.mutateRules(func() error { return s.deleteRule(provider, id, r) }); err != nil {
				s.ruleDetailError(w, r, provider, id, err, returnTo)
				return
			}
			redirectTo := safeReturnTo(returnTo, "/rules?provider="+url.QueryEscape(provider), "/rules")
			http.Redirect(w, r, redirectTo, http.StatusSeeOther)
			return
		default:
			http.NotFound(w, r)
			return
		}
	}
	if r.Method != http.MethodGet || action != "" {
		methodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	returnTo, _ := validReturnTo(r.URL.Query().Get("return_to"), "/rules")
	s.renderRuleDetail(w, r, provider, id, nil, nil, returnTo)
}

func (s *server) handleSummaryAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(s.snapshotFor(currentUser(r)).Stats)
}

func (s *server) validCSRF(r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	want := s.formToken(s.requestCookie(r, "luminate_session"))
	return subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(want)) == 1
}

func (s *server) mutateRules(fn func() error) error {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	return fn()
}

func methodNotAllowed(w http.ResponseWriter, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func currentListURL(r *http.Request, path string) string {
	if r == nil || r.URL == nil || r.URL.Path != path {
		return path
	}
	if query := r.URL.Query().Encode(); query != "" {
		return path + "?" + query
	}
	return path
}

func validReturnTo(raw string, allowedPaths ...string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "", false
	}
	target, err := url.ParseRequestURI(raw)
	if err != nil || target.IsAbs() || target.Host != "" || target.User != nil || target.Fragment != "" {
		return "", false
	}
	for _, allowed := range allowedPaths {
		if target.Path == allowed {
			return target.RequestURI(), true
		}
	}
	return "", false
}

func safeReturnTo(raw, fallback string, allowedPaths ...string) string {
	if target, ok := validReturnTo(raw, allowedPaths...); ok {
		return target
	}
	return fallback
}

func (s *server) ruleDetailError(w http.ResponseWriter, r *http.Request, provider, id string, err error, returnTo string) {
	s.renderRuleDetail(w, r, provider, id, nil, err, returnTo)
}

func (s *server) renderRuleDetail(w http.ResponseWriter, r *http.Request, provider, id string, test *RuleTestResult, formErr error, returnTo string) {
	snap := s.snapshotFor(currentUser(r))
	rows := snap.RuleRows
	if provider == "all" {
		rows = groupRuleRows(snap.RuleRows)
	}
	for _, row := range rows {
		if ruleRowMatchesRoute(row, provider, id) {
			related := findingsForRule(snap.Findings, row, 20)
			s.render(w, r, "rule_detail", pageData{
				Title:           "Rule",
				Active:          "rules",
				Snap:            snap,
				RuleRow:         &row,
				RelatedFindings: related,
				TestResult:      test,
				FormError:       errorString(formErr),
				ReturnTo:        returnTo,
			})
			return
		}
	}
	http.Error(w, "rule not found", http.StatusNotFound)
}

func ruleRowMatchesRoute(row RuleRow, provider, id string) bool {
	if provider == "all" {
		return row.ApplyAll && row.Provider == "all" && row.ID == id
	}
	return row.Provider == provider && (row.ID == id || (row.Builtin && row.Name == id))
}

func (s *server) render(w http.ResponseWriter, r *http.Request, name string, data pageData) {
	user := currentUser(r)
	data.Username, data.Admin = user.actor, user.admin
	data.CSRFToken = s.formToken(s.requestCookie(r, "luminate_session"))
	var output bytes.Buffer
	if err := s.tpl.ExecuteTemplate(&output, name, data); err != nil {
		slog.Error("dashboard render failed", "template", name, "err", err)
		http.Error(w, "dashboard rendering failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(output.Bytes())
}
