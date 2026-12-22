package dashboard

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// activityKindVocab restricts "type"-derived activity tagging to a narrow,
// known content-block vocabulary shared by OpenAI/Anthropic-style provider
// schemas. Duplicated from (and must be kept in sync with)
// internal/proxy/inspection_view.go's activityKindVocab — the two operate on
// different node representations (byte-offset-tracked vs. decoded `any`
// trees) so a shared package isn't worth it for ~15 lines of pure data.
var activityKindVocab = map[string]bool{
	"tool_use":             true,
	"tool_result":          true,
	"text":                 true,
	"thinking":             true,
	"redacted_thinking":    true,
	"function_call":        true,
	"function_call_output": true,
	"input_text":           true,
	"output_text":          true,
}

// TraceStep is one node in a session's reconstructed activity chain: a
// prompt, an assistant message, a tool call, or a tool result.
type TraceStep struct {
	Order       int
	RequestID   string
	Direction   string // "request" | "response"
	Path        string // JSON path prefix this step's content block owns
	Kind        string // tool_use, tool_result, text, thinking, tool_call, function_call, function_call_output, ""
	KindLabel   string // display label, e.g. "Tool Call"
	Role        string
	Tool        string
	Snippet     string
	DisplayTime string
	StatusClass string
	Findings    []FindingRow
}

// TraceRow is the full reconstructed activity chain for one session.
type TraceRow struct {
	Steps     []TraceStep
	Available bool
}

// buildTrace reconstructs the ordered prompt -> assistant text/tool call ->
// tool result -> next prompt chain for a session from its already-stored
// request/response previews. Turns whose body can't be parsed structurally
// (streamed SSE previews, truncated/redacted previews) degrade to a single
// flat step per request rather than being dropped or erroring.
func buildTrace(session SessionRow) TraceRow {
	inspections := append([]RequestRow(nil), session.Inspections...)
	transactionOrder := make(map[string]int)
	missingSequence := make(map[string]bool)
	for _, req := range inspections {
		if req.Sequence == 0 {
			missingSequence[req.Provider] = true
		}
		key := req.Provider + "|" + req.TransactionID
		if _, exists := transactionOrder[key]; !exists {
			transactionOrder[key] = len(transactionOrder)
		}
	}
	sort.SliceStable(inspections, func(i, j int) bool {
		if inspections[i].SortTime.Equal(inspections[j].SortTime) {
			if inspections[i].Provider != inspections[j].Provider {
				return inspections[i].Provider < inspections[j].Provider
			}
			if !missingSequence[inspections[i].Provider] && inspections[i].Sequence != inspections[j].Sequence {
				return inspections[i].Sequence < inspections[j].Sequence
			}
			left := inspections[i].Provider + "|" + inspections[i].TransactionID
			right := inspections[j].Provider + "|" + inspections[j].TransactionID
			if left != right {
				return transactionOrder[left] < transactionOrder[right]
			}
			return inspections[i].Direction == "request" && inspections[j].Direction != "request"
		}
		return inspections[i].SortTime.Before(inspections[j].SortTime)
	})

	var steps []TraceStep
	for _, req := range inspections {
		blocks, ok := traceBlocksForRequest(req)
		if !ok || len(blocks) == 0 {
			steps = append(steps, fallbackTraceStep(req, req.Findings))
			continue
		}
		unmatched := req.Findings
		for _, b := range blocks {
			step := TraceStep{
				RequestID:   req.ID,
				Direction:   req.Direction,
				Path:        b.path,
				Kind:        b.kind,
				KindLabel:   kindLabel(b.kind),
				Role:        b.role,
				Tool:        b.tool,
				Snippet:     truncate(b.snippet, 400),
				DisplayTime: req.DisplayTime,
			}
			step.Findings, unmatched = extractMatchingFindings(unmatched, b.path)
			step.StatusClass = aggregateStatus(req.Blocked && hasBlockingFinding(step.Findings), len(step.Findings))
			steps = append(steps, step)
		}
		if len(unmatched) > 0 {
			fallback := fallbackTraceStep(req, unmatched)
			fallback.KindLabel = "Turn"
			steps = append(steps, fallback)
		}
	}
	for i := range steps {
		steps[i].Order = i + 1
	}
	return TraceRow{Steps: steps, Available: len(steps) > 0}
}

func extractMatchingFindings(findings []FindingRow, path string) (matched, rest []FindingRow) {
	for _, f := range findings {
		if f.ActivityPath != "" && (f.ActivityPath == path || strings.HasPrefix(f.ActivityPath, path+".") || strings.HasPrefix(f.ActivityPath, path+"[")) {
			matched = append(matched, f)
		} else {
			rest = append(rest, f)
		}
	}
	return matched, rest
}

func hasBlockingFinding(findings []FindingRow) bool {
	for _, f := range findings {
		if f.Action == "block" {
			return true
		}
	}
	return false
}

func fallbackTraceStep(req RequestRow, findings []FindingRow) TraceStep {
	return TraceStep{
		RequestID:   req.ID,
		Direction:   req.Direction,
		Path:        "",
		Kind:        "",
		KindLabel:   "Turn",
		Role:        "",
		Snippet:     truncate(req.ShortPreview, 400),
		DisplayTime: req.DisplayTime,
		StatusClass: aggregateStatus(req.Blocked, len(findings)),
		Findings:    findings,
	}
}

func kindLabel(kind string) string {
	switch kind {
	case "tool_use", "tool_call", "function_call":
		return "Tool Call"
	case "tool_result", "function_call_output":
		return "Tool Result"
	case "text", "input_text", "output_text":
		return "Message"
	case "thinking", "redacted_thinking":
		return "Reasoning"
	default:
		return "Turn"
	}
}

// traceBlock is one content block or tool call found in a request/response
// body, anchored to the JSON path of its containing object (not the leaf) so
// finding attachment survives the dashboard preview's in-place expansion of
// stringified sub-JSON (e.g. tool_calls[i].function.arguments).
type traceBlock struct {
	path    string
	kind    string
	tool    string
	role    string
	snippet string
}

// traceBlocksForRequest parses a request/response's stored preview and
// extracts its content blocks/tool calls. ok is false when the preview isn't
// structurally parseable (streamed SSE previews, truncated captures, or
// redacted previews) — callers should fall back to a flat per-request step.
func traceBlocksForRequest(req RequestRow) ([]traceBlock, bool) {
	if req.Format != "json" || req.DataPreview == "" || req.DataPreview == "[redacted]" {
		return nil, false
	}
	var root any
	if err := json.Unmarshal([]byte(req.DataPreview), &root); err != nil {
		return nil, false
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, false
	}

	var blocks []traceBlock
	for _, msg := range candidateMessages(obj, req.Direction) {
		blocks = append(blocks, traceBlocksForMessage(msg.value, msg.path)...)
	}
	return blocks, true
}

type candidateMessage struct {
	path  string
	value map[string]any
}

// candidateMessages locates the message-like objects worth walking in a
// request or response body, covering OpenAI chat-completions
// (messages[]/choices[].message) and Anthropic Messages API
// (messages[]/top-level {role,content}) and Responses API input/output shapes.
func candidateMessages(obj map[string]any, direction string) []candidateMessage {
	if messages, ok := obj["messages"].([]any); ok {
		if direction == "request" {
			return trailingNewMessages(messages)
		}
		var out []candidateMessage
		for i, m := range messages {
			if mm, ok := m.(map[string]any); ok {
				out = append(out, candidateMessage{path: "$.messages[" + strconv.Itoa(i) + "]", value: mm})
			}
		}
		return out
	}
	if choices, ok := obj["choices"].([]any); ok {
		var out []candidateMessage
		for i, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if mm, ok := cm["message"].(map[string]any); ok {
				out = append(out, candidateMessage{path: "$.choices[" + strconv.Itoa(i) + "].message", value: mm})
			}
		}
		return out
	}
	field, role := "input", "user"
	if direction == "response" {
		field, role = "output", "assistant"
	}
	switch content := obj[field].(type) {
	case string:
		return []candidateMessage{{path: "$", value: map[string]any{"role": role, "type": field, field: content}}}
	case []any:
		var out []candidateMessage
		for index, item := range content {
			if message, ok := item.(map[string]any); ok {
				if _, exists := message["role"]; !exists {
					message["role"] = role
				}
				out = append(out, candidateMessage{path: "$." + field + "[" + strconv.Itoa(index) + "]", value: message})
			}
		}
		return out
	}
	if _, hasRole := obj["role"]; hasRole {
		if _, hasContent := obj["content"]; hasContent {
			return []candidateMessage{{path: "$", value: obj}}
		}
	}
	return nil
}

// trailingNewMessages returns only the messages appended since the prior
// turn: each request in a session resends its full history, so walking every
// message on every request would render N-1 duplicate steps by the Nth turn.
// A turn appends either one new prompt, or one or more tool-result messages
// (one per tool call in the previous response) followed by the next prompt —
// so retain everything after the preceding assistant message.
func trailingNewMessages(messages []any) []candidateMessage {
	var out []candidateMessage
	for i := len(messages) - 1; i >= 0; i-- {
		mm, ok := messages[i].(map[string]any)
		if !ok {
			continue
		}
		role, _ := mm["role"].(string)
		if role == "assistant" || role == "model" {
			break
		}
		out = append(out, candidateMessage{path: "$.messages[" + strconv.Itoa(i) + "]", value: mm})
	}
	for l, r := 0, len(out)-1; l < r; l, r = l+1, r-1 {
		out[l], out[r] = out[r], out[l]
	}
	return out
}

// traceBlocksForMessage extracts steps from one message-shaped object: a
// plain string content is one "Message" step; a content array yields one
// step per recognized content block; an OpenAI tool_calls array or legacy
// function_call yields one "Tool Call" step each.
func traceBlocksForMessage(msg map[string]any, msgPath string) []traceBlock {
	role, _ := msg["role"].(string)
	var out []traceBlock
	kind, _ := msg["type"].(string)
	if kind == "input" || kind == "output" {
		return []traceBlock{{path: msgPath + "." + kind, kind: "text", role: role, snippet: stringifyValue(msg[kind])}}
	}
	if activityKindVocab[kind] {
		return []traceBlock{{path: msgPath, kind: kind, role: role, tool: blockToolName(msg, kind), snippet: blockSnippet(msg, kind)}}
	}

	switch content := msg["content"].(type) {
	case string:
		if strings.TrimSpace(content) != "" {
			kind := "text"
			if role == "tool" || role == "function" {
				kind = "tool_result"
			}
			out = append(out, traceBlock{path: msgPath + ".content", kind: kind, role: role, snippet: content})
		}
	case []any:
		for i, item := range content {
			block, ok := item.(map[string]any)
			if !ok {
				continue
			}
			path := msgPath + ".content[" + strconv.Itoa(i) + "]"
			kind, _ := block["type"].(string)
			if !activityKindVocab[kind] {
				continue
			}
			out = append(out, traceBlock{
				path:    path,
				kind:    kind,
				role:    role,
				tool:    blockToolName(block, kind),
				snippet: blockSnippet(block, kind),
			})
		}
	}

	if toolCalls, ok := msg["tool_calls"].([]any); ok {
		for i, tc := range toolCalls {
			call, ok := tc.(map[string]any)
			if !ok {
				continue
			}
			out = append(out, traceBlock{
				path:    msgPath + ".tool_calls[" + strconv.Itoa(i) + "]",
				kind:    "tool_call",
				role:    role,
				tool:    nestedFunctionName(call),
				snippet: nestedFunctionArguments(call),
			})
		}
	}

	if fc, ok := msg["function_call"].(map[string]any); ok {
		name, _ := fc["name"].(string)
		args := stringifyValue(fc["arguments"])
		out = append(out, traceBlock{
			path:    msgPath + ".function_call",
			kind:    "function_call",
			role:    role,
			tool:    strings.TrimSpace(name),
			snippet: args,
		})
	}

	return out
}

func blockToolName(block map[string]any, kind string) string {
	if kind != "tool_use" && kind != "function_call" {
		return ""
	}
	name, _ := block["name"].(string)
	return strings.TrimSpace(name)
}

func blockSnippet(block map[string]any, kind string) string {
	switch kind {
	case "text", "input_text", "output_text", "redacted_thinking":
		text, _ := block["text"].(string)
		return text
	case "thinking":
		return stringifyValue(block["thinking"])
	case "tool_use":
		return stringifyValue(block["input"])
	case "tool_result":
		return stringifyValue(block["content"])
	case "function_call_output":
		return stringifyValue(block["output"])
	case "function_call":
		return stringifyValue(block["arguments"])
	default:
		return stringifyValue(block)
	}
}

func nestedFunctionName(call map[string]any) string {
	fn, ok := call["function"].(map[string]any)
	if !ok {
		return ""
	}
	name, _ := fn["name"].(string)
	return strings.TrimSpace(name)
}

func nestedFunctionArguments(call map[string]any) string {
	fn, ok := call["function"].(map[string]any)
	if !ok {
		return ""
	}
	return stringifyValue(fn["arguments"])
}

func stringifyValue(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return ""
		}
		return string(b)
	}
}
