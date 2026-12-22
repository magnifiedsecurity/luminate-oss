package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"luminate/internal/engine"
	"luminate/internal/rules"
	"luminate/internal/store"
)

func TestFullInspectionDefaults(t *testing.T) {
	t.Setenv("LUMINATE_PROVIDER_ROUTES", "local=http://localhost:11434")
	t.Setenv("LUMINATE_MODE", "")
	t.Setenv("LUMINATE_STREAM_MODE", "")
	t.Setenv("LUMINATE_REDACT_TRAFFIC", "")
	opts, err := OptionsFromEnv()
	if err != nil || !opts.Enforce || opts.StreamMode != "buffer" {
		t.Fatalf("default settings: %+v %v", opts, err)
	}
	t.Setenv("LUMINATE_MODE", "observe")
	t.Setenv("LUMINATE_STREAM_MODE", "tee")
	opts, err = OptionsFromEnv()
	if err != nil || opts.Enforce || opts.StreamMode != "tee" {
		t.Fatalf("explicit live streaming: %+v %v", opts, err)
	}
}

func TestCustomPolicyBothDirections(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	detector := engine.New(st)
	detector.SetRedactMode(engine.RedactMask)
	detector.SetProfile("prod")
	// Publish the same custom policy format and atomic replacement as the UI.
	publish := func(action string) {
		t.Helper()
		data, err := json.Marshal([]store.Rule{{ID: "tenant", Name: "internal_reference", Pattern: `(?i)PRIVATE-\d{4}`, Action: action, Severity: "info", Enabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "edit.tmp")
		if err := os.WriteFile(tmp, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "rules.json")); err != nil {
			t.Fatal(err)
		}
	}
	publish("log")
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"output":[{"type":"function_call","arguments":"private-7654"}]}`)
	}))
	defer upstream.Close()
	px, err := New(detector, nil, Config{UpstreamBaseURL: upstream.URL, Enforce: true, MaxInspectBytes: 4})
	if err != nil {
		t.Fatal(err)
	}
	send := func(input string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"input":[{"role":"user","content":"`+input+`"}]}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, req)
		return rec
	}
	if rec := send(`pri\u0076ate-1234`); rec.Code != 200 {
		t.Fatalf("log: %d %s", rec.Code, rec.Body)
	}
	hits, err := st.GetFindings(store.FindingFilter{})
	if err != nil || len(hits) != 2 || hits[0].ActivityPath != "$.output[0].arguments" || hits[1].ActivityRole != "user" {
		t.Fatalf("log evidence: %+v %v", hits, err)
	}
	publish("block")
	if rec := send("PRIVATE-1234"); rec.Code != 403 || calls.Load() != 1 {
		t.Fatalf("request forwarded: %d calls=%d", rec.Code, calls.Load())
	}
	if rec := send("safe"); rec.Code != 403 || calls.Load() != 2 || strings.Contains(rec.Body.String(), "7654") {
		t.Fatalf("response leaked: %d %s", rec.Code, rec.Body)
	}
}

func TestStreamCoverage(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("private-1234-long-content"))
	for _, tc := range []struct{ name, ct, body string }{
		{"unknown field", "text/event-stream", "data: {\"delta\":{\"reasoning_content\":\"priv\"}}\n\ndata: {\"delta\":{\"reasoning_content\":\"ate-1234\"}}\n\n"},
		{"Ollama", "application/x-ndjson", "{\"message\":{\"content\":\"private-\"}}\n{\"message\":{\"content\":\"1234\"}}\n"},
		{"encoded deltas", "text/event-stream", "data: {\"delta\":\"" + encoded[:15] + "\"}\n\ndata: {\"delta\":\"" + encoded[15:] + "\"}\n\n"},
		{"long input", "application/json", `{"input":"` + strings.Repeat("ordinary words ", 800) + encoded + `"}`},
		{"long output", "application/json", `{"answer":"` + strings.Repeat("ordinary words ", 75000) + `private-1234"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := newInspectionView(tc.ct, []byte(tc.body))
			start := strings.Index(view.text, "private-1234")
			if view.err != nil || start < 0 {
				t.Fatalf("missing detection text: %v", view.err)
			}
			spans := view.rawRedactions([]engine.RedactionSpan{{Start: start, End: start + 12, RuleName: "sensitive"}})
			redacted, err := redactTraffic(tc.ct, []byte(tc.body), spans)
			if err != nil || strings.Contains(string(redacted), "priv") || strings.Contains(string(redacted), "1234") || strings.Contains(string(redacted), encoded[:15]) || strings.Contains(string(redacted), encoded[15:]) {
				t.Fatalf("incomplete redaction: %v", err)
			}
			for _, line := range strings.Split(string(redacted), "\n") {
				if line != "" && !json.Valid([]byte(strings.TrimPrefix(line, "data: "))) {
					t.Fatal("redaction broke JSON")
				}
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.ct)
				io.WriteString(w, tc.body)
			}))
			defer upstream.Close()
			detector := regressionEngine(t, []store.Rule{{Name: "sensitive", Pattern: "private-1234", Action: "block"}})
			px, err := New(detector, nil, Config{UpstreamBaseURL: upstream.URL, Enforce: true, StreamMode: "tee"})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			px.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/chat", strings.NewReader("safe")))
			if rec.Code != 403 || !strings.Contains(rec.Body.String(), "response blocked") {
				t.Fatalf("output status %d", rec.Code)
			}
		})
	}
}

func TestUnsupportedOutputFailsClosed(t *testing.T) {
	for _, ct := range []string{"application/x-ndjson", "application/octet-stream"} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ct)
			if ct == "application/octet-stream" {
				w.Header().Set("Content-Encoding", "br")
			}
			io.WriteString(w, "uninspected")
		}))
		defer upstream.Close()
		px, err := New(regressionEngine(t, nil), nil, Config{UpstreamBaseURL: upstream.URL, Enforce: true})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/chat", nil))
		if rec.Code != 503 || strings.Contains(rec.Body.String(), "uninspected") {
			t.Fatalf("unexpected %s result: %d", ct, rec.Code)
		}
	}
}

func TestMetadataNoiseDoesNotHideRealActivity(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SeedBuiltinRules(rules.Builtin()); err != nil {
		t.Fatal(err)
	}
	eng := engine.New(st)
	eng.SetProfile("prod")
	eng.SetRedactMode(engine.RedactMask)

	body := []byte(`{
		"client_metadata":{"session_id":"72675b69-4c5f-47ea-a58b-370780a6d724"},
		"tools":[{"name":"shell","description":"Examples include git reset --hard"}],
		"messages":[
			{"role":"user","content":"Cookie: session_id=72675b69-4c5f-47ea-a58b-370780a6d724"},
			{"role":"assistant","tool_calls":[{"type":"function","function":{"name":"shell","arguments":"git reset --hard"}}]}
		]
	}`)
	view := newInspectionView("application/json", body)
	if view.err != nil {
		t.Fatal(view.err)
	}
	for _, mode := range []engine.RedactTrafficMode{engine.RedactTrafficNone, engine.RedactTrafficAll} {
		eng.SetRedactTrafficMode(mode)
		result, err := eng.InspectWithOptions(view.text, "proxy:req:/v1/chat", engine.InspectOptions{Activities: view.activities})
		if err != nil {
			t.Fatal(err)
		}
		paths := map[string]string{}
		for _, m := range result.Matches {
			paths[m.ActivityPath] = m.RuleName
		}
		if paths["$.messages[0].content"] != "secret_session_cookie" || paths["$.messages[1].tool_calls[0].function.arguments"] != "cmd_destructive_git" {
			t.Errorf("missing real activity in mode %d: %v", mode, paths)
		}
		if mode == engine.RedactTrafficNone {
			if len(paths) != 2 {
				t.Errorf("metadata created extra findings: %v", paths)
			}
		} else if len(result.Redactions) != 4 || len(paths) != 4 {
			t.Errorf("redact-all lost matches: %v", paths)
		}
	}
}
