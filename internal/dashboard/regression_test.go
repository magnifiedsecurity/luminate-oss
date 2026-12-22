package dashboard

import (
	"testing"
	"time"
)

func TestRegressionTracePreservesResponsesAPI(t *testing.T) {
	trace := buildTrace(SessionRow{Inspections: []RequestRow{{ID: "request-1", Direction: "request", Format: "json", DataPreview: `{"input":"hello"}`, Findings: []FindingRow{{ID: "finding-1", ActivityPath: "$.input"}}}}})
	if len(trace.Steps) == 0 {
		t.Errorf("valid Responses API turn and finding completely omitted: %+v", trace)
	}
}

func TestRegressionTracePreservesToolResultsBeforeUserMessage(t *testing.T) {
	trace := buildTrace(SessionRow{Inspections: []RequestRow{{ID: "request-1", Direction: "request", Format: "json", DataPreview: `{"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"bash","arguments":"{}"}}]},{"role":"tool","content":"tool result"},{"role":"user","content":"continue"}]}`}}})
	if len(trace.Steps) < 2 {
		t.Errorf("tool result omitted; steps=%+v", trace.Steps)
	}
}

func TestRegressionTraceSameSecondOrdering(t *testing.T) {
	stamp := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	trace := buildTrace(SessionRow{Inspections: []RequestRow{
		{ID: "request-1", TransactionID: "one", Direction: "request", SortTime: stamp},
		{ID: "response-1", TransactionID: "one", Direction: "response", SortTime: stamp},
		{ID: "request-2", TransactionID: "two", Direction: "request", SortTime: stamp},
		{ID: "response-2", TransactionID: "two", Direction: "response", SortTime: stamp},
	}})
	if trace.Steps[1].RequestID != "response-1" {
		t.Errorf("same-second causal order changed: %s, %s, %s, %s", trace.Steps[0].RequestID, trace.Steps[1].RequestID, trace.Steps[2].RequestID, trace.Steps[3].RequestID)
	}
}

func TestTraceResponsesFunctionItemsAndUnsupportedFallback(t *testing.T) {
	for _, testCase := range []struct {
		body, direction, path, kind string
	}{
		{`{"output":[{"type":"function_call","name":"bash","arguments":"ls"}]}`, "response", "$.output[0].arguments", "function_call"},
		{`{"input":[{"type":"function_call_output","output":"result"}]}`, "request", "$.input[0].output", "function_call_output"},
		{`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}]}`, "response", "$.output[0].content[0].text", "output_text"},
		{`{"unsupported":"hello"}`, "request", "$.unsupported", ""},
	} {
		trace := buildTrace(SessionRow{Inspections: []RequestRow{{ID: "turn", Direction: testCase.direction, Format: "json", DataPreview: testCase.body, Findings: []FindingRow{{ID: "finding", ActivityPath: testCase.path, Action: "block"}}}}})
		if len(trace.Steps) != 1 || trace.Steps[0].Kind != testCase.kind || len(trace.Steps[0].Findings) != 1 || trace.Steps[0].StatusClass == "blocked" {
			t.Fatalf("trace lost content/finding or mislabeled observe traffic: %+v", trace)
		}
	}
}

func TestTraceSameTimestampUsesStoredSequence(t *testing.T) {
	stamp := time.Now()
	trace := buildTrace(SessionRow{Inspections: []RequestRow{
		{ID: "response-2", TransactionID: "two", Direction: "response", SortTime: stamp, Sequence: 4},
		{ID: "request-2", TransactionID: "two", Direction: "request", SortTime: stamp, Sequence: 3},
		{ID: "response-1", TransactionID: "one", Direction: "response", SortTime: stamp, Sequence: 2},
		{ID: "request-1", TransactionID: "one", Direction: "request", SortTime: stamp, Sequence: 1},
	}})
	for index, want := range []string{"request-1", "response-1", "request-2", "response-2"} {
		if trace.Steps[index].RequestID != want {
			t.Fatalf("step %d = %s, want %s", index, trace.Steps[index].RequestID, want)
		}
	}
}
