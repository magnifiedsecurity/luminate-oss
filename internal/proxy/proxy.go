// Package proxy implements an inline LLM-traffic inspection reverse proxy.
//
// Clients point their model-API base URL at this proxy instead of the real
// upstream (e.g. api.anthropic.com). Each proxy instance forwards requests and
// responses transparently to one operator-configured upstream while extracting
// text from both directions and running it through the detection engine. In
// observe mode policy matches do not block traffic, but configured
// traffic redaction still applies. In enforce mode (default) a block-action rule match
// rejects the request or response with a 403.
//
// Provider-agnostic by design: bounded request and response bodies are inspected
// without depending on a provider-specific schema. Live SSE responses are
// copied to a bounded inspection buffer while they stream.
//
// Zero external dependencies — net/http and net/http/httputil only.
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"luminate/internal/engine"
	"luminate/internal/metrics"
	"luminate/internal/store"
)

// Config configures the reverse-proxy core (not the listening server).
type Config struct {
	ProviderName    string        // stable route/provider label stored with inspection records
	UpstreamBaseURL string        // fixed, operator-set upstream (https-only; http allowed for localhost)
	MaxBody         int64         // max request/buffered-response bytes read into memory
	MaxInspectBytes int           // max bytes inspected per streamed (tee'd) response
	StreamMode      string        // "tee" (observe only) | "buffer" (default)
	UpstreamTimeout time.Duration // time allowed to receive upstream response headers
	Enforce         bool          // when true, block-action rule matches reject the traffic
	FailClosed      bool          // reject traffic when inspection cannot complete
}

// Proxy is an inline inspection reverse proxy. Construct with New.
type Proxy struct {
	eng        *engine.Engine
	emitter    *metrics.Emitter
	target     *url.URL
	rp         *httputil.ReverseProxy
	maxBody    int64
	maxInspect int
	streamMode string
	enforce    bool
	failClosed bool
	provider   string

	sessionMu        sync.Mutex
	responseSessions map[string]string
	responseOrder    []string
	responseNext     int
}

type inspectionContext struct {
	attribution      store.Attribution
	transactionID    string
	sessionID        string
	model            string
	parentResponseID string
}

type inspectionContextKey struct{}

var errInspectionUnavailable = errors.New("inspection unavailable")

const maxResponseSessions = 10_000

// New builds a Proxy that forwards to cfg.UpstreamBaseURL.
func New(eng *engine.Engine, emitter *metrics.Emitter, cfg Config) (*Proxy, error) {
	upstream := strings.TrimSpace(cfg.UpstreamBaseURL)
	target, err := url.Parse(upstream)
	if err != nil {
		return nil, errors.New("invalid upstream URL")
	}
	if target.Hostname() == "" {
		return nil, errors.New("upstream url missing host")
	}
	// Anti-SSRF / transport security: upstream must be HTTPS. HTTP is permitted
	// only for explicit local/private upstreams used by local model servers.
	if target.User != nil {
		return nil, errors.New("upstream url must not contain credentials")
	}
	if target.RawQuery != "" || target.Fragment != "" {
		return nil, errors.New("upstream base url must not contain a query or fragment")
	}
	if target.Scheme != "https" && !(target.Scheme == "http" && isLocalHTTPUpstreamHost(target.Hostname())) {
		return nil, errors.New("upstream must be https (http allowed only for local/private upstreams)")
	}

	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 10 * 1024 * 1024
	}
	if cfg.MaxInspectBytes <= 0 {
		cfg.MaxInspectBytes = 1024 * 1024
	}
	if cfg.UpstreamTimeout <= 0 {
		cfg.UpstreamTimeout = 120 * time.Second
	}
	if cfg.StreamMode != "tee" || cfg.Enforce || cfg.FailClosed {
		cfg.StreamMode = "buffer"
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: cfg.UpstreamTimeout, // bounds time-to-first-byte, not stream duration
		// TLS verification stays ON — never InsecureSkipVerify.
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}

	px := &Proxy{
		eng:              eng,
		emitter:          emitter,
		target:           target,
		maxBody:          cfg.MaxBody,
		maxInspect:       cfg.MaxInspectBytes,
		streamMode:       cfg.StreamMode,
		enforce:          cfg.Enforce,
		failClosed:       cfg.FailClosed || cfg.Enforce,
		provider:         strings.TrimSpace(cfg.ProviderName),
		responseSessions: make(map[string]string),
	}
	px.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)         // route to the configured upstream; preserves path+query
			pr.Out.Host = target.Host // Host header must match upstream (and TLS SNI)
			// Force an uncompressed response so we can inspect it.
			pr.Out.Header.Del("Accept-Encoding")
			// Never forward the proxy's own auth token upstream. (Proxy-Authorization
			// is hop-by-hop and already removed by the reverse proxy; deleting it
			// explicitly is defensive and documents intent.)
			pr.Out.Header.Del("Proxy-Authorization")
			// Cookies are shared across ports on the same host. Keep dashboard
			// sessions and other browser credentials out of provider requests.
			pr.Out.Header.Del("Cookie")
			pr.Out.Trailer = nil
			// Do not forward client-supplied forwarding headers to the upstream
			// (avoid leaking/spoofing internal addresses to the provider).
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Luminate-Session-ID")
		},
		ModifyResponse: px.modifyResponse,
		ErrorHandler:   px.errorHandler,
		Transport:      transport,
		FlushInterval:  -1, // flush each write immediately so SSE streams pass through live
	}
	return px, nil
}

// ServeHTTP inspects the request body (bounded), then forwards to the upstream.
func (px *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
		writeError(w, http.StatusBadRequest, "protocol upgrades are not supported")
		return
	}
	if !identityEncoding(r.Header) {
		writeError(w, http.StatusUnsupportedMediaType, "encoded request bodies are not supported")
		return
	}
	actor, _ := r.Context().Value(gatewayActorKey{}).(store.Attribution)
	meta := inspectionContext{
		attribution:   actor,
		transactionID: trackingID(),
		sessionID:     cleanSessionID(r.Header.Get("X-Luminate-Session-ID")),
	}
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, px.maxBody)
		body, err := io.ReadAll(limited)
		if err != nil {
			slog.Warn("[security] proxy request body rejected", "path", sanitizePath(r.URL.Path), "err", err)
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large or unreadable")
			return
		}
		contentType := r.Header.Get("Content-Type")
		view := newInspectionView(contentType, body)
		meta.model = view.meta.model
		meta.parentResponseID = view.meta.parentResponseID
		if meta.sessionID == "" {
			meta.sessionID = view.meta.sessionID
		}
		if meta.sessionID == "" && meta.parentResponseID != "" {
			meta.sessionID = px.sessionForResponse(meta.responseKey(meta.parentResponseID))
		}
		if meta.sessionID == "" {
			meta.sessionID = meta.transactionID
		}
		format := payloadFormat(contentType, body)
		result, inspectErr := px.inspectView(view, "proxy:req:"+sanitizePath(r.URL.Path), engine.InspectOptions{
			Context:          r.Context(),
			SchemaVersion:    1,
			Provider:         px.provider,
			PreviewFunc:      lazyInspectionPreview(contentType, body, view),
			DataSize:         len(body),
			Attribution:      meta.attribution,
			TransactionID:    meta.transactionID,
			SessionID:        meta.sessionID,
			ParentResponseID: meta.parentResponseID,
			Direction:        "request",
			Endpoint:         sanitizePath(r.URL.Path),
			Model:            meta.model,
			ContentType:      contentType,
			Format:           format,
			Streamed:         view.meta.stream,
		})
		result.Redactions = view.rawRedactions(result.Redactions)
		if inspectErr != nil && px.failClosed {
			writeError(w, http.StatusServiceUnavailable, "security inspection unavailable")
			return
		}
		if px.enforce && result.Blocked {
			px.writeBlocked(w, "request", result.BlockingRules)
			return // do not forward to upstream
		}
		if result.Redacted {
			body, err = redactTraffic(r.Header.Get("Content-Type"), body, result.Redactions)
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, "security redaction unavailable")
				return
			}
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}

		// Restore the body so the reverse proxy can forward the inspected bytes.
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	if meta.sessionID == "" {
		meta.sessionID = meta.transactionID
	}
	r = r.WithContext(context.WithValue(r.Context(), inspectionContextKey{}, meta))
	px.rp.ServeHTTP(w, r)
}

// modifyResponse inspects the upstream response without altering forwarded bytes.
func (px *Proxy) modifyResponse(resp *http.Response) error {
	// Providers must not set cookies on the gateway or dashboard host.
	resp.Header.Del("Set-Cookie")
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified || (resp.Request != nil && resp.Request.Method == http.MethodHead) {
		return nil
	}
	ct := resp.Header.Get("Content-Type")
	path := "/"
	if resp.Request != nil {
		path = resp.Request.URL.Path
	}
	source := "proxy:resp:" + sanitizePath(path)
	var meta inspectionContext
	if resp.Request != nil {
		meta, _ = resp.Request.Context().Value(inspectionContextKey{}).(inspectionContext)
	}
	streamed := isEventStream(ct) || payloadFormat(ct, nil) == "ndjson"
	// The HTTP transport decodes negotiated gzip. Refuse any remaining
	// content coding instead of matching against compressed bytes.
	if !identityEncoding(resp.Header) {
		return fmt.Errorf("%w: unsupported upstream content encoding", errInspectionUnavailable)
	}

	// Tee (stream live, inspect on close) is only safe when not enforcing —
	// already-streamed bytes can't be recalled to block a response.
	if px.streamMode != "buffer" && !px.enforce {
		resp.Body = newTeeInspector(resp.Body, px.maxInspect, func(content []byte, total int, truncated bool) {
			view := newInspectionView(ct, content)
			format := payloadFormat(ct, content)
			model := meta.model
			if model == "" {
				model = view.meta.model
			}
			responseID := view.meta.responseID
			result, _ := px.inspectView(view, source, engine.InspectOptions{
				Context:          context.WithoutCancel(responseInspectionContext(resp)),
				SchemaVersion:    1,
				Provider:         px.provider,
				PreviewFunc:      lazyInspectionPreview(ct, content, view),
				DataSize:         total,
				CaptureTruncated: truncated,
				Attribution:      meta.attribution,
				TransactionID:    meta.transactionID,
				SessionID:        meta.sessionID,
				ParentResponseID: meta.parentResponseID,
				ResponseID:       responseID,
				Direction:        "response",
				Endpoint:         sanitizePath(path),
				Model:            model,
				ContentType:      ct,
				Format:           format,
				Streamed:         streamed,
			})
			result.Redactions = view.rawRedactions(result.Redactions)
			if result.Redacted {
				slog.Warn("[security] response redaction unavailable in tee stream mode", "source", source)
			}
			px.rememberResponseSession(meta.responseKey(responseID), meta.sessionID)
		})
		return nil
	}

	// Buffer: read fully, inspect, then decide whether to deliver or block.
	body, err := readCapped(resp.Body, px.maxBody)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	view := newInspectionView(ct, body)
	format := payloadFormat(ct, body)
	model := meta.model
	if model == "" {
		model = view.meta.model
	}
	responseID := view.meta.responseID
	result, inspectErr := px.inspectView(view, source, engine.InspectOptions{
		Context:          responseInspectionContext(resp),
		SchemaVersion:    1,
		Provider:         px.provider,
		PreviewFunc:      lazyInspectionPreview(ct, body, view),
		DataSize:         len(body),
		Attribution:      meta.attribution,
		TransactionID:    meta.transactionID,
		SessionID:        meta.sessionID,
		ParentResponseID: meta.parentResponseID,
		ResponseID:       responseID,
		Direction:        "response",
		Endpoint:         sanitizePath(path),
		Model:            model,
		ContentType:      ct,
		Format:           format,
		Streamed:         streamed,
	})
	px.rememberResponseSession(meta.responseKey(responseID), meta.sessionID)
	result.Redactions = view.rawRedactions(result.Redactions)
	if inspectErr != nil && px.failClosed {
		return fmt.Errorf("%w: %v", errInspectionUnavailable, inspectErr)
	}
	if px.enforce && result.Blocked {
		px.rewriteBlocked(resp, "response", result.BlockingRules)
		return nil
	}
	if result.Redacted {
		body, err = redactTraffic(ct, body, result.Redactions)
		if err != nil {
			return fmt.Errorf("%w: %v", errInspectionUnavailable, err)
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func (px *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("[security] proxy upstream error", "path", sanitizePath(r.URL.Path), "err", err)
	if errors.Is(err, errInspectionUnavailable) {
		writeError(w, http.StatusServiceUnavailable, "security inspection unavailable")
		return
	}
	writeError(w, http.StatusBadGateway, "upstream request failed")
}

// inspect runs the detection engine over text and emits findings/metrics.
// Whether block/redact decisions are acted on is the caller's choice.
func (px *Proxy) inspect(text, source string, opts engine.InspectOptions) (engine.InspectResult, error) {
	if text == "" {
		return engine.InspectResult{}, nil
	}
	result, err := px.eng.InspectWithOptions(text, source, opts)
	if err != nil {
		slog.Error("[security] proxy inspect failed", "source", source, "err", err)
		return engine.InspectResult{}, err
	}
	for _, m := range result.Matches {
		px.emit(metrics.Event{
			Type:      "finding",
			Source:    source,
			RuleName:  m.RuleName,
			Severity:  m.Severity,
			Action:    m.Action,
			Snippet:   m.Snippet,
			FindingID: m.RuleID,
		})
	}
	px.emit(metrics.Event{
		Type:         "request",
		Source:       source,
		DataSize:     inspectedDataSize(text, opts),
		FindingCount: len(result.Matches),
		Blocked:      result.Blocked && px.enforce,
	})
	if result.Blocked && px.enforce {
		px.emit(metrics.Event{
			Type:     "blocked",
			Source:   source,
			Severity: "critical",
			RuleName: strings.Join(result.BlockingRules, ","),
		})
	}
	if result.Redacted {
		px.emit(metrics.Event{
			Type:     "redacted",
			Source:   source,
			Severity: "warn",
			RuleName: strings.Join(result.RedactionRules, ","),
			Action:   "redact",
			DataSize: len(text),
		})
	}
	if len(result.Matches) > 0 {
		mode := "observe"
		if px.enforce {
			mode = "enforce"
		}
		slog.Info("[security] proxy findings", "mode", mode, "source", source,
			"count", len(result.Matches), "would_block", result.Blocked, "redacted", result.Redacted)
	}
	return result, nil
}

func (px *Proxy) inspectView(view inspectionView, source string, opts engine.InspectOptions) (engine.InspectResult, error) {
	if view.err != nil {
		if px.failClosed {
			return engine.InspectResult{}, view.err
		}
		opts.CaptureTruncated = true
		slog.Warn("inspection incomplete", "source", source, "err", view.err)
	}
	opts.Activities = view.activities
	opts.Enforce = px.enforce
	return px.inspect(view.text, source, opts)
}

func responseInspectionContext(response *http.Response) context.Context {
	if response.Request != nil {
		return response.Request.Context()
	}
	return context.Background()
}

func inspectionPreview(contentType string, body []byte, view inspectionView) (string, string) {
	if view.err != nil {
		return string(body), payloadFormat(contentType, body)
	}
	return readablePayload(contentType, body)
}

func lazyInspectionPreview(contentType string, body []byte, view inspectionView) func() string {
	return func() string {
		preview, _ := inspectionPreview(contentType, body, view)
		return preview
	}
}

func redactTraffic(contentType string, body []byte, spans []engine.RedactionSpan) ([]byte, error) {
	redacted := redactBody(contentType, body, spans)
	if bytes.Equal(body, redacted) {
		return nil, errors.New("no safe redaction could be applied")
	}
	return redacted, nil
}

func inspectedDataSize(text string, opts engine.InspectOptions) int {
	if opts.DataSize > 0 {
		return opts.DataSize
	}
	return len(text)
}

func (px *Proxy) emit(event metrics.Event) {
	if px.emitter != nil {
		px.emitter.Emit(event)
	}
}

// writeBlocked emits a 403 to the client for a blocked request (before forwarding).
func (px *Proxy) writeBlocked(w http.ResponseWriter, direction string, rules []string) {
	id := blockedLog(direction, rules)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(blockedBody(direction, rules, id))
}

// rewriteBlocked replaces a blocked upstream response in place with a 403, so
// the disallowed content never reaches the client.
func (px *Proxy) rewriteBlocked(resp *http.Response, direction string, rules []string) {
	id := blockedLog(direction, rules)
	payload, _ := json.MarshalIndent(blockedBody(direction, rules, id), "", "  ")
	resp.StatusCode = http.StatusForbidden
	resp.Status = "403 Forbidden"
	resp.Header = http.Header{} // drop upstream headers; serve only our own
	resp.Trailer = nil
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Header.Set("Content-Length", strconv.Itoa(len(payload)))
	resp.Body = io.NopCloser(bytes.NewReader(payload))
	resp.ContentLength = int64(len(payload))
}

func blockedLog(direction string, rules []string) string {
	id := trackingID()
	slog.Warn("[security] blocked "+direction, "tracking_id", id, "rules", strings.Join(rules, ","))
	return id
}

func blockedBody(direction string, rules []string, id string) map[string]any {
	return map[string]any{
		"error":       direction + " blocked by gateway policy",
		"blocked_by":  rules,
		"tracking_id": id,
	}
}

func redactBody(contentType string, body []byte, spans []engine.RedactionSpan) []byte {
	if len(body) == 0 || len(spans) == 0 {
		return body
	}
	spans = mergeRedactionSpans(spans)
	jsonBody := payloadFormat(contentType, body) == "json"
	if jsonBody {
		return redactJSONBody(body, spans)
	}
	return redactRawBody(body, spans, false)
}

func mergeRedactionSpans(spans []engine.RedactionSpan) []engine.RedactionSpan {
	ordered := append([]engine.RedactionSpan(nil), spans...)
	sort.Slice(ordered, func(left, right int) bool {
		if ordered[left].Start == ordered[right].Start {
			return ordered[left].End > ordered[right].End
		}
		return ordered[left].Start < ordered[right].Start
	})
	merged := ordered[:0]
	for _, span := range ordered {
		if len(merged) > 0 && span.Start < merged[len(merged)-1].End {
			previous := &merged[len(merged)-1]
			if span.End > previous.End {
				previous.End = span.End
			}
			previous.JSONValue = previous.JSONValue || span.JSONValue
			continue
		}
		merged = append(merged, span)
	}
	return merged
}

func redactJSONBody(body []byte, spans []engine.RedactionSpan) []byte {
	redacted := redactRawBody(body, spans, true)
	if json.Valid(redacted) {
		return redacted
	}
	redacted = redactJSONStringsContainingSpans(body, spans)
	if json.Valid(redacted) {
		slog.Warn("[security] used whole-string JSON redaction fallback")
		return redacted
	}
	slog.Warn("[security] skipped unsafe JSON redaction because fallback was invalid")
	return body
}

func redactJSONStringsContainingSpans(body []byte, spans []engine.RedactionSpan) []byte {
	ranges := jsonStringContentRanges(body)
	type repl struct {
		start, end int
		labels     map[string]bool
	}
	var repls []repl
	for _, r := range ranges {
		var labels map[string]bool
		for _, sp := range spans {
			if sp.Start < r.end && sp.End > r.start {
				if labels == nil {
					labels = map[string]bool{}
				}
				labels[cleanRedactionLabel(sp.RuleName)] = true
			}
		}
		if len(labels) > 0 {
			repls = append(repls, repl{start: r.start, end: r.end, labels: labels})
		}
	}
	if len(repls) == 0 {
		return body
	}
	sort.Slice(repls, func(i, j int) bool { return repls[i].start < repls[j].start })
	var out bytes.Buffer
	cursor := 0
	for _, r := range repls {
		if r.start < cursor {
			continue
		}
		out.Write(body[cursor:r.start])
		out.WriteString(redactionValue(r.labels))
		cursor = r.end
	}
	out.Write(body[cursor:])
	return out.Bytes()
}

func redactionValue(labels map[string]bool) string {
	if len(labels) == 0 {
		return "[redacted:data]"
	}
	names := make([]string, 0, len(labels))
	for name := range labels {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 1 {
		return "[redacted:" + names[0] + "]"
	}
	return "[redacted:" + strings.Join(names, "+") + "]"
}

func redactRawBody(body []byte, spans []engine.RedactionSpan, jsonStringsOnly bool) []byte {
	stringRanges := jsonStringContentRanges(body)
	type repl struct {
		start, end int
		value      string
	}
	repls := make([]repl, 0, len(spans))
	for _, sp := range spans {
		if sp.Start < 0 || sp.End > len(body) || sp.Start >= sp.End {
			continue
		}
		if jsonStringsOnly && !sp.JSONValue && !spanInsideAnyRange(sp.Start, sp.End, stringRanges) {
			continue
		}
		value := "[redacted:" + cleanRedactionLabel(sp.RuleName) + "]"
		if sp.JSONValue {
			value = strconv.Quote(value)
		}
		repls = append(repls, repl{start: sp.Start, end: sp.End, value: value})
	}
	if len(repls) == 0 {
		return body
	}
	sort.Slice(repls, func(i, j int) bool { return repls[i].start < repls[j].start })
	var out bytes.Buffer
	cursor := 0
	for _, r := range repls {
		if r.start < cursor {
			continue
		}
		out.Write(body[cursor:r.start])
		out.WriteString(r.value)
		cursor = r.end
	}
	out.Write(body[cursor:])
	return out.Bytes()
}

type byteRange struct {
	start int
	end   int
}

func jsonStringContentRanges(body []byte) []byteRange {
	var ranges []byteRange
	inString := false
	escaped := false
	start := 0
	for i, c := range body {
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inString {
			escaped = true
			continue
		}
		if c != '"' {
			continue
		}
		if inString {
			ranges = append(ranges, byteRange{start: start, end: i})
			inString = false
		} else {
			inString = true
			start = i + 1
		}
	}
	return ranges
}

func spanInsideAnyRange(start, end int, ranges []byteRange) bool {
	for _, r := range ranges {
		if start >= r.start && end <= r.end {
			return true
		}
	}
	return false
}

func cleanRedactionLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, s)
	if s == "" {
		return "data"
	}
	return s
}

// ---- display formatting -----------------------------------------------------

// readablePayload creates a display-only representation. Inspection and
// forwarding continue to use the original bytes so formatting cannot change a
// provider protocol or invalidate redaction offsets.
func readablePayload(contentType string, body []byte) (string, string) {
	format := payloadFormat(contentType, body)
	switch format {
	case "json":
		if pretty, ok := readableJSON(body); ok {
			return pretty, format
		}
	case "sse":
		return readableSSE(body), format
	}
	return string(body), format
}

func readableJSON(body []byte) (string, bool) {
	trimmed := bytes.TrimSpace(body)
	var indented bytes.Buffer
	if err := json.Indent(&indented, trimmed, "", "  "); err != nil {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", false
	}
	value, changed := expandEmbeddedJSON(value, 0)
	if !changed {
		return indented.String(), true
	}
	out, err := json.MarshalIndent(value, "", "  ")
	return string(out), err == nil
}

// expandEmbeddedJSON makes provider fields such as text, arguments,
// partial_json and input_json_delta readable when their value is itself a
// JSON-encoded object or array. Scalar strings remain strings.
func expandEmbeddedJSON(value any, depth int) (any, bool) {
	if depth >= 8 {
		return value, false
	}
	switch typed := value.(type) {
	case map[string]any:
		changed := false
		for key, child := range typed {
			var childChanged bool
			typed[key], childChanged = expandEmbeddedJSON(child, depth+1)
			changed = changed || childChanged
		}
		return typed, changed
	case []any:
		changed := false
		for i, child := range typed {
			var childChanged bool
			typed[i], childChanged = expandEmbeddedJSON(child, depth+1)
			changed = changed || childChanged
		}
		return typed, changed
	case string:
		trimmed := strings.TrimSpace(typed)
		if len(trimmed) < 2 || trimmed[0] != '{' && trimmed[0] != '[' || !json.Valid([]byte(trimmed)) {
			return typed, false
		}
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var nested any
		if err := dec.Decode(&nested); err != nil {
			return typed, false
		}
		nested, _ = expandEmbeddedJSON(nested, depth+1)
		return nested, true
	default:
		return value, false
	}
}

func payloadFormat(contentType string, body []byte) string {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType == "application/x-ndjson" || mediaType == "application/ndjson" || mediaType == "application/jsonl" {
		return "ndjson"
	}
	if mediaType == "text/event-stream" {
		return "sse"
	}
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") || json.Valid(bytes.TrimSpace(body)) {
		return "json"
	}
	if strings.HasPrefix(mediaType, "text/") {
		return "text"
	}
	if mediaType == "" {
		return "unknown"
	}
	return "binary"
}

func isEventStream(contentType string) bool {
	return payloadFormat(contentType, nil) == "sse"
}

func readableSSE(body []byte) string {
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	var out strings.Builder
	var fields []string
	var data []string

	flush := func() {
		if len(fields) == 0 && len(data) == 0 {
			return
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		for _, field := range fields {
			out.WriteString(field)
			out.WriteByte('\n')
		}
		if len(data) > 0 {
			payload := strings.Join(data, "\n")
			pretty, format := readablePayload("application/json", []byte(payload))
			out.WriteString("data:")
			out.WriteByte('\n')
			if format == "json" && json.Valid([]byte(payload)) {
				for _, line := range strings.Split(pretty, "\n") {
					out.WriteString("  ")
					out.WriteString(line)
					out.WriteByte('\n')
				}
			} else {
				out.WriteString("  ")
				out.WriteString(payload)
				out.WriteByte('\n')
			}
		}
		fields = fields[:0]
		data = data[:0]
	}

	for _, line := range lines {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			value := strings.TrimPrefix(line, "data:")
			value = strings.TrimPrefix(value, " ")
			data = append(data, value)
			continue
		}
		fields = append(fields, line)
	}
	flush()
	return strings.TrimSuffix(out.String(), "\n")
}

func identityEncoding(header http.Header) bool {
	for _, encoding := range header.Values("Content-Encoding") {
		if encoding = strings.TrimSpace(encoding); encoding != "" && !strings.EqualFold(encoding, "identity") {
			return false
		}
	}
	return true
}

func (m inspectionContext) responseKey(id string) string {
	if id == "" {
		return ""
	}
	return m.attribution.Scope() + "\x00" + id
}

func (px *Proxy) sessionForResponse(responseID string) string {
	px.sessionMu.Lock()
	defer px.sessionMu.Unlock()
	return px.responseSessions[responseID]
}

func (px *Proxy) rememberResponseSession(responseID, sessionID string) {
	if responseID == "" || sessionID == "" {
		return
	}
	px.sessionMu.Lock()
	defer px.sessionMu.Unlock()
	if _, exists := px.responseSessions[responseID]; exists {
		px.responseSessions[responseID] = sessionID
		return
	}
	if len(px.responseOrder) < maxResponseSessions {
		px.responseOrder = append(px.responseOrder, responseID)
	} else {
		evicted := px.responseOrder[px.responseNext]
		delete(px.responseSessions, evicted)
		px.responseOrder[px.responseNext] = responseID
		px.responseNext = (px.responseNext + 1) % maxResponseSessions
	}
	px.responseSessions[responseID] = sessionID
}

func cleanSessionID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return ""
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return value
}

// ---- streaming tee ----------------------------------------------------------

// teeInspector forwards reads downstream unchanged while copying up to cap bytes
// into an inspection buffer. onClose runs once when the stream is closed.
type teeInspector struct {
	rc      io.ReadCloser
	buf     bytes.Buffer
	cap     int
	total   int
	sawEOF  bool
	onClose func([]byte, int, bool)
	closed  bool
}

func newTeeInspector(rc io.ReadCloser, cap int, onClose func([]byte, int, bool)) *teeInspector {
	return &teeInspector{rc: rc, cap: cap, onClose: onClose}
}

func (t *teeInspector) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if errors.Is(err, io.EOF) {
		t.sawEOF = true
	}
	if n > 0 {
		t.total += n
		if remaining := t.cap - t.buf.Len(); remaining > 0 {
			if n <= remaining {
				t.buf.Write(p[:n])
			} else {
				t.buf.Write(p[:remaining])
			}
		}
	}
	return n, err
}

func (t *teeInspector) Close() error {
	err := t.rc.Close()
	if !t.closed {
		t.closed = true
		t.onClose(t.buf.Bytes(), t.total, t.total > t.buf.Len() || !t.sawEOF)
	}
	return err
}

// ---- helpers ----------------------------------------------------------------

// readCapped reads up to max bytes, returning an error if the source exceeds it
// (so enforcement-mode buffering fails closed rather than truncating traffic).
func readCapped(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("response exceeds max size %d bytes", max)
	}
	return b, nil
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]string{"error": msg})
}

// sanitizePath strips control characters and caps length so request paths are
// safe to use as finding source labels and in logs.
func sanitizePath(p string) string {
	if len(p) > 256 {
		p = p[:256]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, p)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isLocalHTTPUpstreamHost(host string) bool {
	if isLoopbackHost(host) || host == "host.docker.internal" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsPrivate()
}
