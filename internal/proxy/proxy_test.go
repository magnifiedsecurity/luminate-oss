package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"luminate/internal/engine"
	"luminate/internal/metrics"
	"luminate/internal/rules"
	"luminate/internal/store"
	"luminate/internal/testfixtures"
)

func TestInspectionViewDecodesJSONAndMapsWholeStringRedaction(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"first line\nemail jane@corp.company"}]}`)
	view := newInspectionView("application/json", body)
	if !strings.Contains(view.text, "path=$.messages[0].content role=user") {
		t.Fatalf("inspection view missing provenance: %q", view.text)
	}
	if !strings.Contains(view.text, "first line\nemail jane@corp.company") {
		t.Fatalf("inspection view did not decode JSON string: %q", view.text)
	}
	if !strings.Contains(view.text, "content = first line") {
		t.Fatalf("inspection view missing semantic field name: %q", view.text)
	}
	start := strings.Index(view.text, "jane@corp.company")
	spans := view.rawRedactions([]engine.RedactionSpan{{Start: start, End: start + len("jane@corp.company"), RuleName: "pii_email"}})
	if len(spans) != 1 {
		t.Fatalf("raw redactions = %+v, want one", spans)
	}
	redacted := redactBody("application/json", body, spans)
	if !json.Valid(redacted) || bytes.Contains(redacted, []byte("jane@corp.company")) {
		t.Fatalf("mapped redaction is unsafe: %s", redacted)
	}
}

func TestInspectionViewReassemblesSSETextDeltas(t *testing.T) {
	token := testfixtures.GitLab()
	const delta = "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n"
	body := []byte(fmt.Sprintf(delta+delta, token[:16], token[16:]))
	view := newInspectionView("text/event-stream", body)
	start := strings.Index(view.text, token)
	if start < 0 {
		t.Fatalf("SSE view did not reassemble token: %q", view.text)
	}
	spans := view.rawRedactions([]engine.RedactionSpan{{Start: start, End: start + len(token), RuleName: "secret_gitlab_token"}})
	if len(spans) != 2 {
		t.Fatalf("raw redactions = %+v, want both SSE fragments", spans)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}
	eng := engine.New(st)
	eng.SetProfile("prod")
	result, err := eng.Inspect(view.text, "proxy:resp:/v1/chat")
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	found := false
	for _, match := range result.Matches {
		found = found || match.RuleName == "secret_gitlab_token"
	}
	if !found {
		t.Fatalf("reassembled SSE token was not detected: %+v", result.Matches)
	}
}

func TestInspectionViewPreservesJSONFieldContextForRules(t *testing.T) {
	body := []byte(fmt.Sprintf(`{"api_key":%q}`, testfixtures.APIKey()))
	view := newInspectionView("application/json", body)
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}
	eng := engine.New(st)
	eng.SetProfile("prod")
	result, err := eng.Inspect(view.text, "proxy:req:/v1/chat")
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	for _, match := range result.Matches {
		if match.RuleName == "secret_api_key" {
			return
		}
	}
	t.Fatalf("JSON field-aware secret was not detected: view=%q matches=%+v", view.text, result.Matches)
}

func TestNewAllowsDockerHostHTTPUpstream(t *testing.T) {
	_, err := New(nil, nil, Config{
		UpstreamBaseURL: "http://host.docker.internal:1234",
		UpstreamTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
}

func TestNewAllowsPrivateHTTPUpstream(t *testing.T) {
	_, err := New(nil, nil, Config{
		UpstreamBaseURL: "http://10.10.100.39:1234",
		UpstreamTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
}

func TestNewRejectsPublicHTTPUpstream(t *testing.T) {
	_, err := New(nil, nil, Config{
		UpstreamBaseURL: "http://example.com",
		UpstreamTimeout: 5 * time.Second,
	})
	if err == nil {
		t.Fatal("New() error = nil, want error")
	}
}

func TestNewRejectsCredentialsQueryAndFragmentInUpstream(t *testing.T) {
	for _, upstream := range []string{
		"https://user:pass@example.com",
		"https://example.com?region=west",
		"https://example.com#fragment",
	} {
		if _, err := New(nil, nil, Config{UpstreamBaseURL: upstream}); err == nil {
			t.Errorf("New(%q) error = nil, want validation error", upstream)
		}
	}
}

func TestProxyRejectsInspectionBypassProtocols(t *testing.T) {
	px, err := New(nil, nil, Config{UpstreamBaseURL: "https://api.openai.com"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	tests := []struct {
		name   string
		method string
		header http.Header
		status int
	}{
		{name: "connect", method: http.MethodConnect, status: http.StatusBadRequest},
		{name: "upgrade", method: http.MethodGet, header: http.Header{"Upgrade": {"websocket"}}, status: http.StatusBadRequest},
		{name: "encoded", method: http.MethodPost, header: http.Header{"Content-Encoding": {"gzip"}}, status: http.StatusUnsupportedMediaType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/v1/responses", strings.NewReader("body"))
			req.Header = tt.header
			rec := httptest.NewRecorder()
			px.ServeHTTP(rec, req)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
		})
	}
}

func TestProxyFailsClosedWhenRulesCannotBeRead(t *testing.T) {
	called := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	if err := st.SeedBuiltinRules([]store.Rule{{
		Name: "test", Pattern: "secret", Severity: "critical", Action: "block",
	}}); err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte("{"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	emitter := metrics.New(metrics.Config{})
	defer emitter.Close()
	px, err := New(engine.New(st), emitter, Config{
		UpstreamBaseURL: upstream.URL,
		Enforce:         true,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"input":"hello"}`))
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	if called {
		t.Fatal("upstream was called after inspection failed")
	}
}

func TestProxyRequestInspectionStoresReadableSnippetAndPreview(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	err = st.SeedBuiltinRules([]store.Rule{{
		Name:     "test_secret",
		Pattern:  "secret-[0-9]+",
		Severity: "critical",
		Action:   "log",
	}})
	if err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}

	emitter := metrics.New(metrics.Config{})
	defer emitter.Close()
	eng := engine.New(st)
	eng.SetRedactTrafficMode(engine.RedactTrafficRule)

	px, err := New(eng, emitter, Config{
		UpstreamBaseURL: upstream.URL,
		MaxBody:         1024 * 1024,
		MaxInspectBytes: 1024 * 1024,
		StreamMode:      "buffer",
		UpstreamTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	body := []byte(`{"input":"small payload preview with secret-12345"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	px.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	findings, err := st.GetFindings(store.FindingFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetFindings() error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("len(findings) = %d, want 1", len(findings))
	}
	if strings.HasPrefix(findings[0].Snippet, "sha256:") {
		t.Fatalf("stored snippet = %q, want readable snippet", findings[0].Snippet)
	}
	if !strings.Contains(findings[0].Snippet, "secret-12345") {
		t.Fatalf("stored snippet = %q, want secret context", findings[0].Snippet)
	}

	requests, err := st.GetRequests(store.RequestFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetRequests() error = %v", err)
	}
	var matched *store.Request
	for i := range requests {
		if requests[i].FindingCount == 1 && strings.HasPrefix(requests[i].Source, "proxy:req:") {
			matched = &requests[i]
			break
		}
	}
	if matched == nil {
		t.Fatalf("requests = %+v, want request inspection row with one finding", requests)
	}
	if matched.DataPreview == "[redacted]" {
		t.Fatal("request preview = [redacted], want readable payload preview")
	}
	if !strings.Contains(matched.DataPreview, "small payload preview with secret-12345") {
		t.Fatalf("request preview = %q, want request payload text", matched.DataPreview)
	}
}

func TestProxyStoresReadableCrossModelRequestAndSSEMetadata(t *testing.T) {
	requestBody := []byte(`{"model":"model-x","stream":true,"input":{"items":[1,true,"hello"]}}`)
	responseBody := "event: response.output_text.delta\n" +
		`data: {"type":"response.output_text.delta","delta":"hello","index":0}` + "\n\n" +
		"data: [DONE]\n\n"
	var upstreamBody []byte
	var upstreamSessionHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSessionHeader = r.Header.Get("X-Luminate-Session-ID")
		var err error
		upstreamBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = io.WriteString(w, responseBody)
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	px, err := New(engine.New(st), nil, Config{
		ProviderName:    "openai",
		UpstreamBaseURL: upstream.URL,
		MaxInspectBytes: 1024 * 1024,
		StreamMode:      "tee",
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/vnd.openai.request+json")
	req.Header.Set("X-Luminate-Session-ID", "conversation-42")
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, req)

	if !bytes.Equal(upstreamBody, requestBody) {
		t.Fatalf("upstream body changed:\n got: %s\nwant: %s", upstreamBody, requestBody)
	}
	if upstreamSessionHeader != "" {
		t.Fatalf("X-Luminate-Session-ID leaked upstream: %q", upstreamSessionHeader)
	}
	if rec.Body.String() != responseBody {
		t.Fatalf("response body changed:\n got: %q\nwant: %q", rec.Body.String(), responseBody)
	}

	requests, err := st.GetRequests(store.RequestFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetRequests() error = %v", err)
	}
	if len(requests) != 2 {
		t.Fatalf("len(requests) = %d, want 2: %+v", len(requests), requests)
	}
	var storedRequest, storedResponse *store.Request
	for i := range requests {
		switch requests[i].Direction {
		case "request":
			storedRequest = &requests[i]
		case "response":
			storedResponse = &requests[i]
		}
	}
	if storedRequest == nil || storedResponse == nil {
		t.Fatalf("directions not stored: %+v", requests)
	}
	if storedRequest.Model != "model-x" || storedResponse.Model != "model-x" {
		t.Fatalf("models = request %q response %q, want model-x", storedRequest.Model, storedResponse.Model)
	}
	if storedRequest.SchemaVersion != 1 || storedRequest.Provider != "openai" || storedResponse.Provider != "openai" {
		t.Fatalf("schema/provider metadata = request %+v response %+v", storedRequest, storedResponse)
	}
	if storedRequest.TransactionID == "" || storedRequest.TransactionID != storedResponse.TransactionID {
		t.Fatalf("transaction IDs = request %q response %q", storedRequest.TransactionID, storedResponse.TransactionID)
	}
	if storedRequest.SessionID != "conversation-42" || storedResponse.SessionID != "conversation-42" {
		t.Fatalf("session IDs = request %q response %q", storedRequest.SessionID, storedResponse.SessionID)
	}
	if storedRequest.Format != "json" || !strings.Contains(storedRequest.DataPreview, "\n  \"input\": {") {
		t.Fatalf("request format/preview = %q %q", storedRequest.Format, storedRequest.DataPreview)
	}
	if storedResponse.Format != "sse" || !storedResponse.Streamed {
		t.Fatalf("response format/streamed = %q %v", storedResponse.Format, storedResponse.Streamed)
	}
	if !strings.Contains(storedResponse.DataPreview, "data:\n  {\n    \"type\"") {
		t.Fatalf("response preview is not expanded SSE JSON: %q", storedResponse.DataPreview)
	}
}

func TestProxyMarksTruncatedTeeInspectionWithoutTruncatingClient(t *testing.T) {
	responseBody := `{"model":"model-y","output":"abcdefghijklmnopqrstuvwxyz"}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	px, err := New(engine.New(st), nil, Config{
		UpstreamBaseURL: upstream.URL,
		MaxInspectBytes: 16,
		StreamMode:      "tee",
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if rec.Body.String() != responseBody {
		t.Fatalf("client body = %q, want complete response", rec.Body.String())
	}
	requests, err := st.GetRequests(store.RequestFilter{Limit: 10})
	if err != nil || len(requests) != 1 {
		t.Fatalf("GetRequests() = %+v, %v", requests, err)
	}
	if !requests[0].InspectionTruncated || !requests[0].Truncated {
		t.Fatalf("truncation flags = inspection %v preview %v", requests[0].InspectionTruncated, requests[0].Truncated)
	}
	if requests[0].DataSize != len(responseBody) {
		t.Fatalf("data size = %d, want %d", requests[0].DataSize, len(responseBody))
	}
}

func TestReadablePayloadSniffsJSONWithoutContentType(t *testing.T) {
	preview, format := readablePayload("", []byte(`{"values":[1,true,null]}`))
	if format != "json" {
		t.Fatalf("format = %q, want json", format)
	}
	if preview != "{\n  \"values\": [\n    1,\n    true,\n    null\n  ]\n}" {
		t.Fatalf("preview = %q", preview)
	}
}

func TestReadablePayloadExpandsJSONEncodedTextFields(t *testing.T) {
	preview, format := readablePayload("application/json", []byte(`{"type":"tool","text":"{\"path\":\"/tmp/report\",\"limit\":2}"}`))
	if format != "json" || !json.Valid([]byte(preview)) {
		t.Fatalf("readable payload = %q, %q", preview, format)
	}
	if strings.Contains(preview, `\"path\"`) || !strings.Contains(preview, `"text": {`) || !strings.Contains(preview, `"limit": 2`) {
		t.Fatalf("embedded text JSON was not expanded: %s", preview)
	}
}

func TestExtractSessionIDUsesStableJSONFields(t *testing.T) {
	for _, body := range []string{
		`{"session_id":"session-a"}`,
		`{"conversation_id":"conversation-a"}`,
		`{"thread_id":"thread-a"}`,
	} {
		if got := newInspectionView("application/json", []byte(body)).meta.sessionID; got == "" {
			t.Fatalf("extractSessionID(%s) = empty", body)
		}
	}
	if got := newInspectionView("application/json", []byte(`{"previous_response_id":"resp-1"}`)).meta.sessionID; got != "" {
		t.Fatalf("extractSessionID(previous_response_id) = %q, want empty", got)
	}
}

func TestExtractResponseChainIDsAcrossJSONAndSSE(t *testing.T) {
	if got := newInspectionView("application/json", []byte(`{"previous_response_id":"resp-parent"}`)).meta.parentResponseID; got != "resp-parent" {
		t.Fatalf("previous response id = %q", got)
	}
	if got := newInspectionView("application/json", []byte(`{"id":"resp-json"}`)).meta.responseID; got != "resp-json" {
		t.Fatalf("JSON response id = %q", got)
	}
	sse := []byte("event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp-sse\"}}\n\n")
	if got := newInspectionView("text/event-stream", sse).meta.responseID; got != "resp-sse" {
		t.Fatalf("SSE response id = %q", got)
	}
}

func TestProxyCombinesPreviousResponseTurnsIntoOneSession(t *testing.T) {
	responseNumber := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		responseNumber++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, fmt.Sprintf(`{"id":"resp-%d","output":"ok"}`, responseNumber))
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	px, err := New(engine.New(st), nil, Config{UpstreamBaseURL: upstream.URL, StreamMode: "buffer"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	for _, body := range []string{`{"input":"first"}`, `{"input":"second","previous_response_id":"resp-1"}`} {
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
		}
	}

	requests, err := st.GetRequests(store.RequestFilter{Limit: 10})
	if err != nil || len(requests) != 4 {
		t.Fatalf("GetRequests() = %+v, %v", requests, err)
	}
	sessions := map[string]bool{}
	seenParent, seenResponse := false, false
	for _, request := range requests {
		sessions[request.SessionID] = true
		seenParent = seenParent || request.ParentResponseID == "resp-1"
		seenResponse = seenResponse || request.ResponseID == "resp-1"
	}
	if len(sessions) != 1 || !seenParent || !seenResponse {
		t.Fatalf("response chain was not combined/persisted: %+v", requests)
	}
}

func TestProxyRedactActionScrubsRequestBeforeForwarding(t *testing.T) {
	var upstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		upstreamBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	err = st.SeedBuiltinRules([]store.Rule{{
		Name:     "pii_email",
		Pattern:  `[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`,
		Severity: "warn",
		Action:   "redact",
	}})
	if err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}

	emitter := metrics.New(metrics.Config{})
	defer emitter.Close()
	eng := engine.New(st)
	eng.SetRedactTrafficMode(engine.RedactTrafficRule)

	px, err := New(eng, emitter, Config{
		UpstreamBaseURL: upstream.URL,
		MaxBody:         1024 * 1024,
		MaxInspectBytes: 1024 * 1024,
		StreamMode:      "buffer",
		UpstreamTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	body := []byte(`{"input":"email alice.smith@corp.company for onboarding"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	px.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(upstreamBody, "alice.smith@corp.company") {
		t.Fatalf("upstream body was not redacted: %s", upstreamBody)
	}
	if !strings.Contains(upstreamBody, "[redacted:pii_email]") {
		t.Fatalf("upstream body = %q, want redaction marker", upstreamBody)
	}
	if !json.Valid([]byte(upstreamBody)) {
		t.Fatalf("upstream body is not valid JSON: %s", upstreamBody)
	}

	requests, err := st.GetRequests(store.RequestFilter{Limit: 10})
	if err != nil {
		t.Fatalf("GetRequests() error = %v", err)
	}
	if len(requests) == 0 {
		t.Fatal("len(requests) = 0, want request record")
	}
	if strings.Contains(requests[0].DataPreview, "alice.smith@corp.company") {
		t.Fatalf("request preview stored sensitive value: %q", requests[0].DataPreview)
	}
}

func TestProxyRedactionKeepsJSONValidWhenRuleMatchesStructure(t *testing.T) {
	var upstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		upstreamBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	err = st.SeedBuiltinRules([]store.Rule{
		{
			Name:     "bad_structural_match",
			Pattern:  `"input":"[^"]+corp\.invalid`,
			Severity: "warn",
			Action:   "log",
		},
		{
			Name:     "pii_email",
			Pattern:  `[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`,
			Severity: "warn",
			Action:   "log",
		},
	})
	if err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}

	emitter := metrics.New(metrics.Config{})
	defer emitter.Close()
	eng := engine.New(st)
	eng.SetRedactTrafficMode(engine.RedactTrafficAll)

	px, err := New(eng, emitter, Config{
		UpstreamBaseURL: upstream.URL,
		MaxBody:         1024 * 1024,
		MaxInspectBytes: 1024 * 1024,
		StreamMode:      "buffer",
		UpstreamTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	body := []byte(`{"model":"local-test","input":"email alice.smith@corp.company for onboarding"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	px.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !json.Valid([]byte(upstreamBody)) {
		t.Fatalf("upstream body is not valid JSON: %s", upstreamBody)
	}
	if strings.Contains(upstreamBody, "alice.smith@corp.company") {
		t.Fatalf("upstream body was not redacted: %s", upstreamBody)
	}
	if !strings.Contains(upstreamBody, "[redacted:pii_email]") {
		t.Fatalf("upstream body = %q, want email redaction marker", upstreamBody)
	}
}

func TestProxyRedactionFallsBackToWholeJSONString(t *testing.T) {
	var upstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll() error = %v", err)
		}
		upstreamBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	err = st.SeedBuiltinRules([]store.Rule{{
		Name:     "escape_breaker",
		Pattern:  `n`,
		Severity: "warn",
		Action:   "redact",
	}})
	if err != nil {
		t.Fatalf("SeedBuiltinRules() error = %v", err)
	}

	emitter := metrics.New(metrics.Config{})
	defer emitter.Close()
	eng := engine.New(st)
	eng.SetRedactTrafficMode(engine.RedactTrafficRule)

	px, err := New(eng, emitter, Config{
		UpstreamBaseURL: upstream.URL,
		MaxBody:         1024 * 1024,
		MaxInspectBytes: 1024 * 1024,
		StreamMode:      "buffer",
		UpstreamTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	body := []byte(`{"input":"line\nnext"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	px.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !json.Valid([]byte(upstreamBody)) {
		t.Fatalf("upstream body is not valid JSON: %s", upstreamBody)
	}
	if strings.Contains(upstreamBody, `line\nnext`) || strings.Contains(upstreamBody, "next") {
		t.Fatalf("upstream body was not fallback-redacted: %s", upstreamBody)
	}
	if !strings.Contains(upstreamBody, "[redacted:escape_breaker]") {
		t.Fatalf("upstream body = %q, want fallback redaction marker", upstreamBody)
	}
}

func TestResponseSessionCacheIsBounded(t *testing.T) {
	px := &Proxy{responseSessions: make(map[string]string)}
	for i := 0; i <= maxResponseSessions; i++ {
		px.rememberResponseSession(fmt.Sprintf("response-%d", i), fmt.Sprintf("session-%d", i))
	}

	if got := len(px.responseSessions); got != maxResponseSessions {
		t.Fatalf("response session cache size = %d, want %d", got, maxResponseSessions)
	}
	if got := px.sessionForResponse("response-0"); got != "" {
		t.Fatalf("oldest response session = %q, want evicted", got)
	}
	newest := fmt.Sprintf("response-%d", maxResponseSessions)
	if got := px.sessionForResponse(newest); got != fmt.Sprintf("session-%d", maxResponseSessions) {
		t.Fatalf("newest response session = %q, want retained", got)
	}

	px.rememberResponseSession("response-1", "updated-session")
	if got := len(px.responseSessions); got != maxResponseSessions {
		t.Fatalf("updated cache size = %d, want %d", got, maxResponseSessions)
	}
	if got := px.sessionForResponse("response-1"); got != "updated-session" {
		t.Fatalf("updated response session = %q, want updated-session", got)
	}
}

func TestProxySeparatesBrowserCookiesFromProviderAuthentication(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Cookie")) != 0 || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("gateway credentials reached the provider")
		}
		if r.Header.Get("Authorization") != "Bearer provider" || r.Header.Get("X-Api-Key") != "provider-key" {
			t.Error("provider credentials were removed")
		}
		w.Header().Add("Set-Cookie", "luminate_session=unexpected; Path=/")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	px, err := New(engine.New(st), nil, Config{UpstreamBaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Add("Cookie", "luminate_session=first; luminate_login_csrf=second")
	req.Header.Add("Cookie", "__Host-luminate_session=third; __Host-luminate_login_csrf=fourth")
	req.Header.Set("Proxy-Authorization", "Bearer gateway")
	req.Header.Set("Authorization", "Bearer provider")
	req.Header.Set("X-Api-Key", "provider-key")
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("unexpected response status or cookies: %d %v", rec.Code, rec.Header())
	}
}
