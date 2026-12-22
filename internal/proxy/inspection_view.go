package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"iter"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"luminate/internal/engine"
)

// inspectionView is a decoded, provider-neutral representation used only for
// detection. raw remains the source of truth for forwarding. Mappings let a
// redaction decision made against decoded text be applied safely to raw bytes.
type inspectionView struct {
	meta       payloadMetadata
	text       string
	mappings   []inspectionMapping
	activities []engine.ActivitySpan
	builder    *strings.Builder
	err        error
}

const (
	maxInspectionDepth = 128
	maxInspectionNodes = 25_000
	maxInspectionText  = 32 << 20
	maxInspectionPath  = 4096
)

func (v *inspectionView) size() int {
	if v.builder == nil {
		return 0
	}
	return v.builder.Len()
}

func (v *inspectionView) append(text string) {
	if v.err != nil {
		return
	}
	if len(text) > maxInspectionText-v.size() {
		v.err = fmt.Errorf("expanded inspection exceeds %d bytes", maxInspectionText)
		return
	}
	if v.builder == nil {
		v.builder = &strings.Builder{}
	}
	v.builder.WriteString(text)
}

func (v *inspectionView) finish() {
	if v.builder != nil {
		v.text = v.builder.String()
	}
}

type inspectionMapping struct {
	viewStart int
	viewEnd   int
	rawStart  int
	rawEnd    int
	whole     bool
	jsonValue bool
}

func newInspectionView(contentType string, body []byte) inspectionView {
	switch payloadFormat(contentType, body) {
	case "json":
		if view, ok := jsonInspectionView(body, 0); ok {
			return view
		}
		return inspectionView{text: string(body), err: fmt.Errorf("invalid JSON or inspection structure limit exceeded")}
	case "sse", "ndjson":
		if view := streamInspectionView(body, isEventStream(contentType)); view.text != "" || view.err != nil {
			return view
		}
	}
	return inspectionView{
		text: string(body),
		mappings: []inspectionMapping{{
			viewEnd: len(body),
			rawEnd:  len(body),
		}},
	}
}

func (v inspectionView) rawRedactions(spans []engine.RedactionSpan) []engine.RedactionSpan {
	var out []engine.RedactionSpan
	seen := make(map[string]bool)
	for _, span := range spans {
		first := sort.Search(len(v.mappings), func(i int) bool { return v.mappings[i].viewEnd > span.Start })
		for _, m := range v.mappings[first:] {
			if m.viewStart >= span.End {
				break
			}
			start := maxInt(span.Start, m.viewStart)
			end := minInt(span.End, m.viewEnd)
			if start >= end {
				continue
			}
			rawStart, rawEnd := m.rawStart, m.rawEnd
			if !m.whole {
				rawStart += start - m.viewStart
				rawEnd = m.rawStart + end - m.viewStart
			}
			key := fmt.Sprintf("%d:%d:%s", rawStart, rawEnd, span.RuleName)
			if !seen[key] {
				seen[key] = true
				out = append(out, engine.RedactionSpan{Start: rawStart, End: rawEnd, RuleName: span.RuleName, JSONValue: m.jsonValue})
			}
		}
	}
	return out
}

type jsonInspectionNode struct {
	kind     byte
	key      string
	text     string
	rawStart int
	rawEnd   int
	children []*jsonInspectionNode
}

type jsonInspectionParser struct {
	data  []byte
	base  int
	nodes int
}

// Read routing metadata from the same tree used for detection. This avoids
// decoding a potentially large model request separately for each field.
type payloadMetadata struct {
	model, sessionID, parentResponseID, responseID string
	stream                                         bool
}

func (n *jsonInspectionNode) field(key string) *jsonInspectionNode {
	if n != nil && n.kind == 'o' {
		for i := len(n.children) - 1; i >= 0; i-- {
			if n.children[i].key == key {
				return n.children[i]
			}
		}
	}
	return nil
}

func (n *jsonInspectionNode) stringField(key string) string {
	if c := n.field(key); c != nil && c.kind == 's' {
		return c.text
	}
	return ""
}

func (m *payloadMetadata) read(root *jsonInspectionNode) {
	if m.model == "" {
		m.model = strings.TrimSpace(root.stringField("model"))
	}
	if m.responseID == "" {
		m.responseID = cleanSessionID(root.field("response").stringField("id"))
		if m.responseID == "" {
			m.responseID = cleanSessionID(root.stringField("id"))
		}
	}
	for _, key := range []string{"session_id", "conversation_id", "thread_id"} {
		if m.sessionID == "" {
			m.sessionID = cleanSessionID(root.stringField(key))
		}
	}
	if m.parentResponseID == "" {
		m.parentResponseID = cleanSessionID(root.stringField("previous_response_id"))
	}
	if stream := root.field("stream"); stream != nil && stream.kind == 'v' {
		m.stream = stream.text == "true"
	}
}

func jsonInspectionView(body []byte, rawBase int) (inspectionView, bool) {
	root, ok := parseInspectionJSON(body, rawBase)
	if !ok {
		return inspectionView{}, false
	}
	var view inspectionView
	view.meta.read(root)
	walkInspectionJSON(root, "$", "", "", "", &view)
	view.finish()
	return view, true
}

// activityKindVocab restricts "type"-derived activity tagging to a narrow,
// known content-block vocabulary shared by OpenAI/Anthropic-style provider
// schemas. "function" is deliberately excluded: it appears both on a real
// OpenAI tool_calls[i].type (an invocation) and on a request's tools[i].type
// (a tool *definition*, not a call) — those are disambiguated by path shape
// (see toolCallsArrayPath) instead of by this vocabulary.
//
// Keep in sync with internal/dashboard/trace.go's activityKindVocab.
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

// toolCallsArrayPath matches a path pointing at one element of an OpenAI-style
// tool_calls array (e.g. "$.messages[1].tool_calls[0]"). Such an object is
// always a real tool invocation regardless of its own "type" value.
//
// Keep in sync with internal/dashboard/trace.go's isToolCallsEntry.
var toolCallsArrayPath = regexp.MustCompile(`\.tool_calls\[\d+\]$`)

func isToolCallsEntry(path string) bool {
	return toolCallsArrayPath.MatchString(path)
}

// extractNestedFunctionName pulls the "name" field out of a nested "function"
// object, e.g. tool_calls[i].function.name in an OpenAI tool call entry.
func extractNestedFunctionName(n *jsonInspectionNode) string {
	if n.kind != 'o' {
		return ""
	}
	for _, child := range n.children {
		if !strings.EqualFold(child.key, "function") || child.kind != 'o' {
			continue
		}
		for _, grandchild := range child.children {
			if strings.EqualFold(grandchild.key, "name") && grandchild.kind == 's' {
				return sanitizeProvenance(grandchild.text)
			}
		}
	}
	return ""
}

func parseInspectionJSON(body []byte, rawBase int) (*jsonInspectionNode, bool) {
	p := jsonInspectionParser{data: body, base: rawBase}
	i := skipJSONSpace(body, 0)
	root, next, ok := p.value(i, 0)
	return root, ok && skipJSONSpace(body, next) == len(body)
}

func (p *jsonInspectionParser) value(i, depth int) (*jsonInspectionNode, int, bool) {
	p.nodes++
	if depth > maxInspectionDepth || p.nodes > maxInspectionNodes {
		return nil, i, false
	}
	i = skipJSONSpace(p.data, i)
	if i >= len(p.data) {
		return nil, i, false
	}
	switch p.data[i] {
	case '"':
		text, end, ok := parseJSONString(p.data, i)
		if !ok {
			return nil, i, false
		}
		return &jsonInspectionNode{kind: 's', text: text, rawStart: p.base + i + 1, rawEnd: p.base + end - 1}, end, true
	case '{':
		n := &jsonInspectionNode{kind: 'o'}
		i = skipJSONSpace(p.data, i+1)
		if i < len(p.data) && p.data[i] == '}' {
			return n, i + 1, true
		}
		for {
			key, end, ok := parseJSONString(p.data, i)
			if !ok {
				return nil, i, false
			}
			i = skipJSONSpace(p.data, end)
			if i >= len(p.data) || p.data[i] != ':' {
				return nil, i, false
			}
			child, next, ok := p.value(i+1, depth+1)
			if !ok {
				return nil, i, false
			}
			child.key = key
			n.children = append(n.children, child)
			i = skipJSONSpace(p.data, next)
			if i >= len(p.data) {
				return nil, i, false
			}
			if p.data[i] == '}' {
				return n, i + 1, true
			}
			if p.data[i] != ',' {
				return nil, i, false
			}
			i = skipJSONSpace(p.data, i+1)
		}
	case '[':
		n := &jsonInspectionNode{kind: 'a'}
		i = skipJSONSpace(p.data, i+1)
		if i < len(p.data) && p.data[i] == ']' {
			return n, i + 1, true
		}
		for {
			child, next, ok := p.value(i, depth+1)
			if !ok {
				return nil, i, false
			}
			n.children = append(n.children, child)
			i = skipJSONSpace(p.data, next)
			if i >= len(p.data) {
				return nil, i, false
			}
			if p.data[i] == ']' {
				return n, i + 1, true
			}
			if p.data[i] != ',' {
				return nil, i, false
			}
			i = skipJSONSpace(p.data, i+1)
		}
	default:
		end := i
		for end < len(p.data) && !bytes.ContainsRune([]byte(" \t\r\n,]}"), rune(p.data[end])) {
			end++
		}
		if end == i || !json.Valid(p.data[i:end]) {
			return nil, i, false
		}
		return &jsonInspectionNode{kind: 'v', text: string(p.data[i:end]), rawStart: p.base + i, rawEnd: p.base + end}, end, true
	}
}

func parseJSONString(data []byte, start int) (string, int, bool) {
	if start >= len(data) || data[start] != '"' {
		return "", start, false
	}
	escaped, needsDecode := false, false
	for i := start + 1; i < len(data); i++ {
		if escaped {
			escaped = false
			continue
		}
		if data[i] == '\\' {
			escaped, needsDecode = true, true
			continue
		}
		if data[i] < 0x20 {
			return "", start, false
		}
		if data[i] == '"' {
			if !needsDecode && utf8.Valid(data[start+1:i]) {
				return string(data[start+1 : i]), i + 1, true
			}
			var text string
			err := json.Unmarshal(data[start:i+1], &text)
			return text, i + 1, err == nil
		}
	}
	return "", start, false
}

func walkInspectionJSON(n *jsonInspectionNode, path, inheritedRole, inheritedKind, inheritedTool string, view *inspectionView) {
	if view.err != nil {
		return
	}
	if len(path) > maxInspectionPath {
		view.err = fmt.Errorf("inspection path exceeds %d bytes", maxInspectionPath)
		return
	}
	role := inheritedRole
	kind := inheritedKind
	tool := inheritedTool
	if n.kind == 'o' {
		for _, child := range n.children {
			if strings.EqualFold(child.key, "role") && child.kind == 's' {
				role = sanitizeProvenance(child.text)
			}
			if strings.EqualFold(child.key, "type") && child.kind == 's' && activityKindVocab[child.text] {
				kind = child.text
			}
		}
		if isToolCallsEntry(path) {
			kind = "tool_call"
			tool = extractNestedFunctionName(n)
		} else if kind == "tool_use" || kind == "function_call" {
			for _, child := range n.children {
				if strings.EqualFold(child.key, "name") && child.kind == 's' {
					tool = sanitizeProvenance(child.text)
					break
				}
			}
		}
	}
	switch n.kind {
	case 's', 'v':
		prefix := activityTagPrefix(path, role, kind, tool)
		view.append(prefix)
		activityStart := view.size()
		if field := sanitizeProvenance(n.key); field != "" {
			view.append(field + " = ")
		}
		view.append(n.text)
		view.mappings = append(view.mappings, inspectionMapping{
			viewStart: activityStart,
			viewEnd:   view.size(),
			rawStart:  n.rawStart,
			rawEnd:    n.rawEnd,
			whole:     true,
			jsonValue: n.kind == 'v',
		})
		view.activities = append(view.activities, engine.ActivitySpan{Start: activityStart, End: view.size(), Path: path, Role: role, Kind: kind, Tool: tool})
		view.append("\n")
		if n.kind == 's' {
			appendDecodedRescans(view, path, role, kind, tool, n.text, []inspectionMapping{{rawStart: n.rawStart, rawEnd: n.rawEnd, viewEnd: len(n.text)}})
		}
	case 'o':
		for _, child := range n.children {
			walkInspectionJSON(child, path+jsonPathKey(child.key), role, kind, tool, view)
		}
	case 'a':
		for i, child := range n.children {
			walkInspectionJSON(child, path+"["+strconv.Itoa(i)+"]", role, kind, tool, view)
		}
	}
}

// activityTagPrefix builds the "[luminate path=... role=... kind=... name=...]"
// provenance line prefixed onto every scanned string leaf.
func activityTagPrefix(path, role, kind, tool string) string {
	prefix := "[luminate path=" + path
	if role != "" {
		prefix += " role=" + role
	}
	if kind != "" {
		prefix += " kind=" + kind
	}
	if tool != "" {
		prefix += " name=" + tool
	}
	prefix += "]\n"
	return prefix
}

func jsonPathKey(key string) string {
	if key != "" {
		for _, r := range key {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-') {
				return "['" + sanitizeProvenance(key) + "']"
			}
		}
		return "." + key
	}
	return ".value"
}

func sanitizeProvenance(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, strings.TrimSpace(s))
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// Decode-and-rescan: plain regex matching against raw traffic misses payloads
// obfuscated with a single layer of base64/hex/URL encoding (a common way to
// smuggle an instruction-override phrase or a dangerous shell command past a
// literal-text detector). Each string leaf is additionally scanned for
// encoded spans; a span that decodes to plausible text is appended to the
// view as its own tagged pseudo-field so every rule also runs against the
// decoded content. Decoding is a single pass — a payload encoded more than
// once still evades this step, which is a known limitation, not a bug.
const (
	minDecodedPayloadLen = 8
	printableRatioMin    = 0.85
)

var urlPayloadPattern = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2}){6,}`)

type encodedPayload struct {
	kind, decoded string
	start, end    int
}

// Decode complete logical fields (including reassembled stream deltas).
// Redact each contributing wire fragment as a unit. Replacing only part
// of an encoded value can leave recoverable content behind.
func appendDecodedRescans(view *inspectionView, path, role, kind, tool, text string, origins []inspectionMapping) {
	if len(text) < 18 || view.err != nil {
		return
	}
	for payload := range decodeRescanPayloads(text) {
		prefix := activityTagPrefix(path, role, kind, tool)
		view.append(strings.TrimSuffix(prefix, "]\n") + " decoded=" + payload.kind + "]\n")
		start := view.size()
		view.append(payload.decoded)
		if view.err != nil {
			return
		}
		first := sort.Search(len(origins), func(i int) bool { return origins[i].viewEnd > payload.start })
		for _, m := range origins[first:] {
			if m.viewStart >= payload.end {
				break
			}
			if len(view.mappings) >= maxInspectionNodes {
				view.err = fmt.Errorf("decoded inspection mapping limit exceeded")
				return
			}
			m.viewStart, m.viewEnd, m.whole = start, view.size(), true
			view.mappings = append(view.mappings, m)
		}
		view.activities = append(view.activities, engine.ActivitySpan{Start: start, End: view.size(), Path: path, Role: role, Kind: kind, Tool: tool})
		view.append("\n")
	}
}

func hexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func base64Byte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '+' || c == '/' || c == '-' || c == '_'
}

// Scan runs in linear time without allocating a list of candidates or
// limiting detection to a prefix of a long prompt.
func decodeRescanPayloads(text string) iter.Seq[encodedPayload] {
	return func(yield func(encodedPayload) bool) {
		var b64, hexStart int
		for i := 0; i <= len(text); i++ {
			if i == len(text) || !base64Byte(text[i]) {
				if i-b64 >= 24 {
					end := i
					for end < len(text) && end < i+2 && text[end] == '=' {
						end++
					}
					if dec, ok := tryBase64Decode(text[b64:end]); ok && !yield(encodedPayload{"base64", dec, b64, end}) {
						return
					}
				}
				b64 = i + 1
			}
			if i == len(text) || !hexByte(text[i]) {
				if i-hexStart >= 24 {
					end := i - (i-hexStart)%2
					if dec, ok := tryHexDecode(text[hexStart:end]); ok && !yield(encodedPayload{"hex", dec, hexStart, end}) {
						return
					}
				}
				hexStart = i + 1
			}
		}
		for offset := 0; offset < len(text); {
			loc := urlPayloadPattern.FindStringIndex(text[offset:])
			if loc == nil {
				break
			}
			start, end := offset+loc[0], offset+loc[1]
			if dec, ok := tryURLDecode(text[start:end]); ok && !yield(encodedPayload{"urlenc", dec, start, end}) {
				return
			}
			offset = end
		}
	}
}

func tryBase64Decode(s string) (string, bool) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && looksLikeText(b) {
			return string(b), true
		}
	}
	return "", false
}

func tryHexDecode(s string) (string, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || !looksLikeText(b) {
		return "", false
	}
	return string(b), true
}

func tryURLDecode(s string) (string, bool) {
	dec, err := url.QueryUnescape(s)
	if err != nil || dec == s || !looksLikeText([]byte(dec)) {
		return "", false
	}
	return dec, true
}

// looksLikeText reports whether b is plausible decoded natural-language/code
// text rather than incidental garbage from decoding an unrelated binary blob
// (a real secret, a hash, compressed data) that happened to match the encoded
// pattern.
func looksLikeText(b []byte) bool {
	if len(b) < minDecodedPayloadLen || !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r < 0x7f) || (r > 0x7f && unicode.IsPrint(r)) {
			printable++
		}
	}
	if total == 0 {
		return false
	}
	return float64(printable)/float64(total) >= printableRatioMin
}

// sseBlockMeta is the kind/tool announced for a streamed content block or
// tool call, correlated across SSE events by index since a streaming
// provider announces a block's type/name once and only sends its content in
// later delta events referencing the same index.
type sseBlockMeta struct {
	kind string
	tool string
}

// toolCallsPrefixPattern extracts the tool_calls[i] path prefix from a longer
// path so an argument-delta leaf (e.g.
// "$.choices[0].delta.tool_calls[0].function.arguments") can be correlated
// back to the tool_calls entry that announced its name.
var toolCallsPrefixPattern = regexp.MustCompile(`^(.*\.tool_calls\[\d+\])`)

// scanSSEBlockMeta inspects one decoded SSE event for kind/tool
// announcements and records them in meta, keyed so later events in the same
// stream can resolve their kind/tool by index. Anthropic's
// "content_block_start" event announces a block's type+name once, tagged by
// its top-level "index"; OpenAI's tool_calls entries announce a call's
// function name once per tool_calls[i] path, in whichever chunk first
// carries it.
func scanSSEBlockMeta(root *jsonInspectionNode, meta map[string]sseBlockMeta) {
	if root.kind == 'o' {
		var eventType, indexVal, blockKind, blockTool string
		for _, c := range root.children {
			switch {
			case strings.EqualFold(c.key, "type") && c.kind == 's':
				eventType = c.text
			case strings.EqualFold(c.key, "index") && c.kind == 'v':
				indexVal = c.text
			case strings.EqualFold(c.key, "content_block") && c.kind == 'o':
				for _, cc := range c.children {
					if strings.EqualFold(cc.key, "type") && cc.kind == 's' && activityKindVocab[cc.text] {
						blockKind = cc.text
					}
					if strings.EqualFold(cc.key, "name") && cc.kind == 's' {
						blockTool = sanitizeProvenance(cc.text)
					}
				}
			}
		}
		if eventType == "content_block_start" && indexVal != "" && blockKind != "" {
			meta["idx:"+indexVal] = sseBlockMeta{kind: blockKind, tool: blockTool}
		}
	}
	scanSSEToolCalls(root, "$", meta)
}

func scanSSEToolCalls(n *jsonInspectionNode, path string, meta map[string]sseBlockMeta) {
	if len(path) > maxInspectionPath {
		return
	}
	switch n.kind {
	case 'o':
		if isToolCallsEntry(path) {
			if tool := extractNestedFunctionName(n); tool != "" {
				meta[path] = sseBlockMeta{kind: "tool_call", tool: tool}
			}
		}
		for _, child := range n.children {
			scanSSEToolCalls(child, path+jsonPathKey(child.key), meta)
		}
	case 'a':
		for i, child := range n.children {
			scanSSEToolCalls(child, sseArrayPath(path, child, i), meta)
		}
	}
}

// findTopLevelIndex returns an Anthropic-style streamed event's top-level
// "index" field, used to correlate a content_block_delta event back to the
// content_block_start event that announced its kind/tool.
func findTopLevelIndex(root *jsonInspectionNode) string {
	if root.kind != 'o' {
		return ""
	}
	for _, c := range root.children {
		if strings.EqualFold(c.key, "index") && c.kind == 'v' {
			return c.text
		}
	}
	return ""
}

// resolveSSEMeta looks up the kind/tool for a leaf at path, given the
// current event's top-level index (Anthropic) and any tool_calls[i]
// announcements seen so far in this stream (OpenAI).
func resolveSSEMeta(path, eventIndex string, blockMeta map[string]sseBlockMeta) (kind, tool string) {
	if m := toolCallsPrefixPattern.FindStringSubmatch(path); m != nil {
		if meta, ok := blockMeta[m[1]]; ok {
			return meta.kind, meta.tool
		}
		return "tool_call", ""
	}
	if eventIndex != "" {
		if meta, ok := blockMeta["idx:"+eventIndex]; ok {
			return meta.kind, meta.tool
		}
	}
	return "", ""
}

func streamInspectionView(body []byte, sse bool) inspectionView {
	var out inspectionView
	type field struct {
		text     strings.Builder
		mappings []inspectionMapping
		kind     string
		tool     string
	}
	fields := make(map[string]*field)
	blockMeta := make(map[string]sseBlockMeta)
	totalText, totalMappings := 0, 0
	var inspectionErr error
	addRaw := func(path, text string, rawStart, rawEnd int, whole, jsonValue bool, kind, tool string) {
		if inspectionErr != nil {
			return
		}
		if len(path) > maxInspectionPath || len(text) > maxInspectionText-totalText || totalMappings >= maxInspectionNodes {
			inspectionErr = fmt.Errorf("stream inspection size limit exceeded")
			return
		}
		totalText += len(text)
		totalMappings++
		f := fields[path]
		if f == nil {
			f = &field{}
			fields[path] = f
		}
		if jsonValue && f.text.Len() > 0 {
			f.text.WriteByte('\n')
		}
		start := f.text.Len()
		f.text.WriteString(text)
		f.mappings = append(f.mappings, inspectionMapping{viewStart: start, viewEnd: f.text.Len(), rawStart: rawStart, rawEnd: rawEnd, whole: whole, jsonValue: jsonValue})
		if kind != "" {
			f.kind = kind
		}
		if tool != "" {
			f.tool = tool
		}
	}
	for lineStart := 0; lineStart < len(body) && inspectionErr == nil; {
		lineEnd := bytes.IndexByte(body[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(body)
		} else {
			lineEnd += lineStart
		}
		contentEnd := lineEnd
		if contentEnd > lineStart && body[contentEnd-1] == '\r' {
			contentEnd--
		}
		line := body[lineStart:contentEnd]
		if !sse || bytes.HasPrefix(line, []byte("data:")) {
			off := 0
			if sse {
				off = len("data:")
				if off < len(line) && line[off] == ' ' {
					off++
				}
			}
			payload := line[off:]
			base := lineStart + off
			if root, ok := parseInspectionJSON(payload, base); ok {
				out.meta.read(root)
				scanSSEBlockMeta(root, blockMeta)
				eventIndex := findTopLevelIndex(root)
				collectSSEFields(root, sseEventPath(root), blockMeta, eventIndex, addRaw)
			} else if !sse && len(bytes.TrimSpace(payload)) > 0 {
				inspectionErr = fmt.Errorf("invalid NDJSON or inspection structure limit exceeded")
			} else if len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]")) {
				if bytes.HasPrefix(bytes.TrimSpace(payload), []byte("{")) || bytes.HasPrefix(bytes.TrimSpace(payload), []byte("[")) {
					inspectionErr = fmt.Errorf("invalid SSE JSON or inspection structure limit exceeded")
				}
				addRaw("$.sse.data", string(payload), base, base+len(payload), false, false, "", "")
			}
		}
		if lineEnd == len(body) {
			break
		}
		lineStart = lineEnd + 1
	}
	if inspectionErr != nil {
		return inspectionView{text: string(body), err: inspectionErr}
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		f := fields[key]
		out.append(activityTagPrefix(key, "assistant", f.kind, f.tool))
		offset := out.size()
		out.append(f.text.String())
		for _, m := range f.mappings {
			m.viewStart += offset
			m.viewEnd += offset
			out.mappings = append(out.mappings, m)
		}
		out.activities = append(out.activities, engine.ActivitySpan{Start: offset, End: out.size(), Path: key, Role: "assistant", Kind: f.kind, Tool: f.tool})
		out.append("\n")
		appendDecodedRescans(&out, key, "assistant", f.kind, f.tool, f.text.String(), f.mappings)
		if out.err != nil {
			break
		}
	}
	out.finish()
	return out
}

func sseArrayPath(path string, child *jsonInspectionNode, position int) string {
	index := strconv.Itoa(position)
	if strings.HasSuffix(path, ".tool_calls") || strings.HasSuffix(path, ".choices") {
		for _, field := range child.children {
			if field.key == "index" && field.kind == 'v' {
				if value, err := strconv.ParseUint(field.text, 10, 32); err == nil {
					index = strconv.FormatUint(value, 10)
				}
			}
		}
	}
	return path + "[" + index + "]"
}

func sseEventPath(root *jsonInspectionNode) string {
	if index := findTopLevelIndex(root); index != "" {
		return "$.content_blocks[" + index + "]"
	}
	path := "$"
	for _, key := range []string{"item_id", "output_index", "content_index"} {
		for _, field := range root.children {
			if field.key == key {
				path += "." + key + "[" + strconv.Quote(field.text) + "]"
			}
		}
	}
	return path
}

func collectSSEFields(n *jsonInspectionNode, path string, blockMeta map[string]sseBlockMeta, eventIndex string, add func(path, text string, rawStart, rawEnd int, whole, jsonValue bool, kind, tool string)) {
	if len(path) > maxInspectionPath {
		add(path, "", 0, 0, false, false, "", "")
		return
	}
	switch n.kind {
	case 's', 'v':
		// Model providers can put output in arbitrary fields. Keep logical
		// paths separate and reassemble fragments even for unknown schemas.
		kind, tool := resolveSSEMeta(path, eventIndex, blockMeta)
		add(path, n.text, n.rawStart, n.rawEnd, true, n.kind == 'v', kind, tool)
	case 'o':
		for _, child := range n.children {
			collectSSEFields(child, path+jsonPathKey(child.key), blockMeta, eventIndex, add)
		}
	case 'a':
		for i, child := range n.children {
			collectSSEFields(child, sseArrayPath(path, child, i), blockMeta, eventIndex, add)
		}
	}
}

func skipJSONSpace(data []byte, i int) int {
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n') {
		i++
	}
	return i
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
