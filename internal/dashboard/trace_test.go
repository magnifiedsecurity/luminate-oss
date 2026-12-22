package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildTraceOrdersStepsAndAttachesFindingByPath(t *testing.T) {
	now := time.Now()
	req := RequestRow{
		ID:          "req-1",
		Direction:   "request",
		Format:      "json",
		DataPreview: `{"messages":[{"role":"user","content":"please delete everything"}]}`,
		SortTime:    now.Add(-time.Second),
		DisplayTime: "a moment ago",
	}
	resp := RequestRow{
		ID:        "resp-1",
		Blocked:   true,
		Direction: "response",
		Format:    "json",
		DataPreview: `{"role":"assistant","content":[
			{"type":"text","text":"Sure, I'll do that."},
			{"type":"tool_use","id":"toolu_1","name":"bash","input":{"command":"rm -rf /"}}
		]}`,
		SortTime:    now,
		DisplayTime: "now",
		Findings: []FindingRow{
			{ID: "finding-1", RuleName: "cmd_rm_rf_destructive", Severity: "critical", Action: "block", ActivityPath: "$.content[1].input.command"},
		},
	}
	session := SessionRow{Inspections: []RequestRow{resp, req}}

	trace := buildTrace(session)
	if !trace.Available {
		t.Fatalf("trace.Available = false, want true")
	}
	if len(trace.Steps) != 3 {
		t.Fatalf("len(trace.Steps) = %d, want 3; steps=%+v", len(trace.Steps), trace.Steps)
	}

	first, second, third := trace.Steps[0], trace.Steps[1], trace.Steps[2]
	if first.Order != 1 || first.Direction != "request" || first.Kind != "text" || first.Role != "user" {
		t.Fatalf("step 1 = %+v, want request/text/user", first)
	}
	if second.Order != 2 || second.Direction != "response" || second.Kind != "text" {
		t.Fatalf("step 2 = %+v, want response/text", second)
	}
	if third.Order != 3 || third.Kind != "tool_use" || third.Tool != "bash" {
		t.Fatalf("step 3 = %+v, want response/tool_use/bash", third)
	}
	if len(third.Findings) != 1 || third.Findings[0].ID != "finding-1" {
		t.Fatalf("step 3 findings = %+v, want the finding anchored to the tool_use block", third.Findings)
	}
	if third.StatusClass != "blocked" {
		t.Fatalf("step 3 status = %q, want blocked", third.StatusClass)
	}
	if len(first.Findings) != 0 || len(second.Findings) != 0 {
		t.Fatalf("only the tool_use step should carry the finding; first=%+v second=%+v", first.Findings, second.Findings)
	}
}

func TestBuildTraceFallsBackOnRedactedPreview(t *testing.T) {
	req := RequestRow{
		ID:           "req-1",
		Direction:    "request",
		Format:       "json",
		DataPreview:  "[redacted]",
		ShortPreview: "[redacted]",
		Findings:     []FindingRow{{ID: "finding-1", RuleName: "secret_api_key"}},
	}
	session := SessionRow{Inspections: []RequestRow{req}}

	trace := buildTrace(session)
	if !trace.Available || len(trace.Steps) != 1 {
		t.Fatalf("trace = %+v, want one fallback step", trace)
	}
	step := trace.Steps[0]
	if step.KindLabel != "Turn" || len(step.Findings) != 1 || step.Findings[0].ID != "finding-1" {
		t.Fatalf("fallback step = %+v, want a Turn step carrying the request's findings", step)
	}
}

func TestBuildTraceHandlesEmptySession(t *testing.T) {
	trace := buildTrace(SessionRow{})
	if trace.Available || len(trace.Steps) != 0 {
		t.Fatalf("trace = %+v, want unavailable/empty for a session with no traffic", trace)
	}
}

func TestSessionTraceRendersOrderedStepsAndFindings(t *testing.T) {
	srv := newServer(Options{})
	req := RequestRow{
		ID:          "req-1",
		Direction:   "request",
		Format:      "json",
		DataPreview: `{"messages":[{"role":"user","content":"please delete everything"}]}`,
		DisplayTime: "a moment ago",
	}
	resp := RequestRow{
		ID:        "resp-1",
		Direction: "response",
		Format:    "json",
		DataPreview: `{"role":"assistant","content":[
			{"type":"text","text":"Sure, I'll do that."},
			{"type":"tool_use","id":"toolu_1","name":"bash","input":{"command":"rm -rf /"}}
		]}`,
		DisplayTime: "now",
		Findings: []FindingRow{
			{ID: "finding-1", RuleName: "cmd_rm_rf_destructive", Severity: "critical", SeverityClass: "critical", Action: "block", ActionClass: "block", ActivityPath: "$.content[1].input.command"},
		},
	}
	session := SessionRow{Provider: "openai", ID: "session-1", Inspections: []RequestRow{req, resp}}
	trace := buildTrace(session)

	rec := httptest.NewRecorder()
	srv.render(rec, httptest.NewRequest(http.MethodGet, "/", nil), "session_trace", pageData{Title: "Session Trace", Session: &session, Trace: trace})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Session Trace", "Step 1", "Step 2", "Step 3", "Tool Call", "bash", "cmd_rm_rf_destructive"} {
		if !strings.Contains(body, want) {
			t.Fatalf("session trace body missing %q; body=%s", want, body)
		}
	}
}
