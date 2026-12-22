package dashboard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func previewSummary(req RequestRow) string {
	raw := strings.TrimSpace(req.DataPreview)
	if raw == "" {
		return "No preview captured"
	}
	if raw == "[redacted]" {
		return "Preview hidden by storage redaction"
	}
	var value any
	if json.Unmarshal([]byte(raw), &value) == nil {
		if text := firstPreviewText(value); text != "" {
			return compactPreview(text)
		}
	}
	return compactPreview(storedPreviewText(req))
}

// List pages need just the first line of summary text, even when a stored
// preview contains thousands of words.
func compactPreview(text string) string {
	const limit = 280
	var out strings.Builder
	for word := range strings.FieldsSeq(text) {
		if out.Len() > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(word[:min(len(word), limit+2-out.Len())])
		if out.Len() > limit {
			break
		}
	}
	return truncate(out.String(), limit)
}

func firstPreviewText(value any) string {
	switch typed := value.(type) {
	case string:
		trimmed := strings.TrimSpace(typed)
		if json.Valid([]byte(trimmed)) {
			var nested any
			if json.Unmarshal([]byte(trimmed), &nested) == nil {
				if text := firstPreviewText(nested); text != "" {
					return text
				}
			}
		}
		return trimmed
	case []any:
		for _, item := range typed {
			if text := firstPreviewText(item); text != "" {
				return text
			}
		}
	case map[string]any:
		for _, key := range []string{"text", "content", "input", "prompt", "message", "messages", "output"} {
			if child, ok := typed[key]; ok {
				if text := firstPreviewText(child); text != "" {
					return text
				}
			}
		}
	}
	return ""
}

func storedPreviewText(req RequestRow) string {
	switch req.Format {
	case "json":
		if pretty, ok := readableStoredJSON(req.DataPreview); ok {
			return pretty
		}
	case "sse":
		return readableStoredSSE(req.DataPreview)
	default:
		if pretty, ok := readableStoredJSON(req.DataPreview); ok {
			return pretty
		}
	}
	return req.DataPreview
}

func readableStoredJSON(preview string) (string, bool) {
	trimmed := strings.TrimSpace(preview)
	if trimmed == "" {
		return "", false
	}
	if !json.Valid([]byte(trimmed)) {
		return readableStoredJSONPreview(trimmed)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", false
	}
	value, _ = expandStoredJSON(value, 0)
	return renderStoredJSON(value), true
}

func readableStoredJSONPreview(preview string) (string, bool) {
	if preview == "" || preview[0] != '{' && preview[0] != '[' {
		return "", false
	}

	var b strings.Builder
	b.Grow(len(preview))
	changed := false
	pendingKey := ""

	for i := 0; i < len(preview); {
		if preview[i] != '"' {
			b.WriteByte(preview[i])
			i++
			continue
		}

		rawStart := i
		decoded, end, ok := parseStoredJSONString(preview, i)
		if !ok {
			prev := prevNonSpace(preview, rawStart)
			if prev >= 0 && preview[prev] == ':' && isDecodedTextField(pendingKey) {
				displayValue, _ := decodeStoredTextValue(pendingKey, preview[rawStart+1:])
				if shouldRenderDecodedBlock(pendingKey, displayValue) {
					writeStoredBlockStringWithIndent(&b, displayValue, currentLineIndent(preview, rawStart))
				} else {
					b.WriteString(quoteStoredString(displayValue))
				}
				changed = true
			} else {
				b.WriteString(preview[i:])
			}
			break
		}

		next := nextNonSpace(preview, end)
		prev := prevNonSpace(preview, rawStart)
		quoted := quoteStoredString(decoded)
		if next < len(preview) && preview[next] == ':' {
			b.WriteString(quoted)
			pendingKey = decoded
			if quoted != preview[rawStart:end] {
				changed = true
			}
		} else if prev >= 0 && preview[prev] == ':' {
			displayValue, textChanged := decodeStoredTextValue(pendingKey, decoded)
			if shouldRenderDecodedBlock(pendingKey, displayValue) {
				writeStoredBlockStringWithIndent(&b, displayValue, currentLineIndent(preview, rawStart))
				changed = true
			} else {
				quotedValue := quoteStoredString(displayValue)
				b.WriteString(quotedValue)
				if textChanged || quotedValue != preview[rawStart:end] {
					changed = true
				}
			}
			pendingKey = ""
		} else {
			b.WriteString(quoted)
			if quoted != preview[rawStart:end] {
				changed = true
			}
		}
		i = end
	}

	if !changed {
		return "", false
	}
	return b.String(), true
}

func readableStoredSSE(preview string) string {
	lines := strings.Split(strings.ReplaceAll(preview, "\r\n", "\n"), "\n")
	var out strings.Builder

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "" {
				var block []string
				j := i + 1
				for ; j < len(lines); j++ {
					next := lines[j]
					if next == "" || isSSEFieldLine(next) {
						break
					}
					block = append(block, strings.TrimPrefix(next, "  "))
				}
				payload = strings.TrimSpace(strings.Join(block, "\n"))
				if pretty, ok := readableStoredJSON(payload); ok {
					out.WriteString("data:\n")
					writeIndentedLines(&out, pretty, "  ")
					i = j - 1
					continue
				}
			} else if pretty, ok := readableStoredJSON(payload); ok {
				out.WriteString("data:\n")
				writeIndentedLines(&out, pretty, "  ")
				continue
			}
		}
		out.WriteString(line)
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func isSSEFieldLine(line string) bool {
	if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
		return false
	}
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return false
	}
	for _, r := range line[:idx] {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

func writeIndentedLines(b *strings.Builder, text, prefix string) {
	for _, line := range strings.Split(text, "\n") {
		b.WriteString(prefix)
		b.WriteString(line)
		b.WriteByte('\n')
	}
}

func renderStoredJSON(value any) string {
	var b strings.Builder
	writeStoredJSONValue(&b, value, 0, "")
	return b.String()
}

func writeStoredJSONValue(b *strings.Builder, value any, depth int, field string) {
	switch typed := value.(type) {
	case map[string]any:
		writeStoredJSONObject(b, typed, depth)
	case []any:
		writeStoredJSONArray(b, typed, depth, field)
	case string:
		displayValue, _ := decodeStoredTextValue(field, typed)
		if shouldRenderDecodedBlock(field, displayValue) {
			writeStoredBlockString(b, displayValue, depth)
			return
		}
		b.WriteString(quoteStoredString(displayValue))
	case json.Number:
		b.WriteString(typed.String())
	case bool:
		b.WriteString(strconv.FormatBool(typed))
	case nil:
		b.WriteString("null")
	default:
		b.WriteString(quoteStoredString(fmt.Sprint(typed)))
	}
}

func writeStoredJSONObject(b *strings.Builder, obj map[string]any, depth int) {
	if len(obj) == 0 {
		b.WriteString("{}")
		return
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	b.WriteString("{\n")
	for i, key := range keys {
		writeStoredIndent(b, depth+1)
		b.WriteString(quoteStoredString(key))
		b.WriteString(": ")
		writeStoredJSONValue(b, obj[key], depth+1, key)
		if i < len(keys)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	writeStoredIndent(b, depth)
	b.WriteByte('}')
}

func writeStoredJSONArray(b *strings.Builder, arr []any, depth int, field string) {
	if len(arr) == 0 {
		b.WriteString("[]")
		return
	}
	b.WriteString("[\n")
	for i, item := range arr {
		writeStoredIndent(b, depth+1)
		writeStoredJSONValue(b, item, depth+1, field)
		if i < len(arr)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	writeStoredIndent(b, depth)
	b.WriteByte(']')
}

func shouldRenderDecodedBlock(field, value string) bool {
	if !isDecodedTextField(field) {
		return false
	}
	return strings.ContainsAny(value, "\n\r")
}

func isDecodedTextField(field string) bool {
	switch strings.ToLower(field) {
	case "arguments", "completion", "content", "delta", "definition", "description", "error", "input", "input_json_delta", "message", "output", "output_text", "partial_json", "reasoning_content", "text":
		return true
	default:
		return false
	}
}

func decodeStoredTextValue(field, value string) (string, bool) {
	if !isDecodedTextField(field) {
		return value, false
	}
	return decodeStoredTextEscapes(value)
}

func decodeStoredTextEscapes(value string) (string, bool) {
	decoded := value
	for range 3 {
		next := decodeStoredTextEscapesTargeted(decoded)
		if next == decoded {
			break
		}
		decoded = next
	}
	return decoded, decoded != value
}

func decodeStoredTextEscapesTargeted(value string) string {
	replacements := []struct {
		old string
		new string
	}{
		{`\\r`, "\r"},
		{`\r`, "\r"},
		{`\\n`, "\n"},
		{`\n`, "\n"},
		{`\\\"`, `"`},
		{`\"`, `"`},
		{`\\u003c`, "<"},
		{`\\u003C`, "<"},
		{`\u003c`, "<"},
		{`\u003C`, "<"},
		{`\\u003e`, ">"},
		{`\\u003E`, ">"},
		{`\u003e`, ">"},
		{`\u003E`, ">"},
		{`\\u0026`, "&"},
		{`\u0026`, "&"},
	}
	out := value
	for _, replacement := range replacements {
		out = strings.ReplaceAll(out, replacement.old, replacement.new)
	}
	return out
}

func writeStoredBlockString(b *strings.Builder, value string, depth int) {
	writeStoredBlockStringWithIndent(b, value, strings.Repeat("  ", depth))
}

func writeStoredBlockStringWithIndent(b *strings.Builder, value, indent string) {
	delim := `"""`
	for strings.Contains(value, delim) {
		delim += `"`
	}
	normalized := strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")
	b.WriteString(delim)
	b.WriteByte('\n')
	b.WriteString(normalized)
	if !strings.HasSuffix(normalized, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(indent)
	b.WriteString(delim)
}

func quoteStoredString(value string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return strconv.Quote(value)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func writeStoredIndent(b *strings.Builder, depth int) {
	b.WriteString(strings.Repeat("  ", depth))
}

func parseStoredJSONString(input string, start int) (string, int, bool) {
	if start >= len(input) || input[start] != '"' {
		return "", start, false
	}
	for i := start + 1; i < len(input); i++ {
		switch input[i] {
		case '\\':
			i++
		case '"':
			value, err := strconv.Unquote(input[start : i+1])
			return value, i + 1, err == nil
		}
	}
	return "", start, false
}

func nextNonSpace(input string, start int) int {
	for i := start; i < len(input); i++ {
		if !isJSONSpace(input[i]) {
			return i
		}
	}
	return len(input)
}

func prevNonSpace(input string, start int) int {
	for i := start - 1; i >= 0; i-- {
		if !isJSONSpace(input[i]) {
			return i
		}
	}
	return -1
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\n' || b == '\r' || b == '\t'
}

func currentLineIndent(input string, pos int) string {
	lineStart := strings.LastIndexByte(input[:pos], '\n') + 1
	line := input[lineStart:pos]
	end := 0
	for end < len(line) && (line[end] == ' ' || line[end] == '\t') {
		end++
	}
	return line[:end]
}

// expandStoredJSON decodes JSON-encoded objects and arrays stored in string
// fields such as text, content, arguments, and tool-call deltas.
func expandStoredJSON(value any, depth int) (any, bool) {
	if depth >= 8 {
		return value, false
	}
	switch typed := value.(type) {
	case map[string]any:
		changed := false
		for key, child := range typed {
			var childChanged bool
			typed[key], childChanged = expandStoredJSON(child, depth+1)
			changed = changed || childChanged
		}
		return typed, changed
	case []any:
		changed := false
		for i, child := range typed {
			var childChanged bool
			typed[i], childChanged = expandStoredJSON(child, depth+1)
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
		nested, _ = expandStoredJSON(nested, depth+1)
		return nested, true
	default:
		return value, false
	}
}

func highlightedPreview(preview string, findings []FindingRow, activeFindingID string) template.HTML {
	finding := activeFinding(findings, activeFindingID)
	if finding == nil {
		return template.HTML(html.EscapeString(preview))
	}
	target := bestEvidenceSubstring(preview, finding.Snippet)
	idx := strings.Index(preview, target)
	if target == "" || idx < 0 {
		return template.HTML(html.EscapeString(preview))
	}
	var b strings.Builder
	b.WriteString(html.EscapeString(preview[:idx]))
	b.WriteString(`<mark class="finding-hit">`)
	b.WriteString(html.EscapeString(preview[idx : idx+len(target)]))
	b.WriteString(`</mark>`)
	b.WriteString(html.EscapeString(preview[idx+len(target):]))
	return template.HTML(b.String())
}

func highlightedEvidence(f *FindingRow) template.HTML {
	if f == nil {
		return ""
	}
	before, match, after := f.EvidenceBefore, f.EvidenceMatch, f.EvidenceAfter
	if before == "" && match == "" && after == "" {
		match = strings.TrimSpace(f.Snippet)
	}
	if before == "" && match == "" && after == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString(html.EscapeString(before))
	b.WriteString(`<mark class="finding-hit" id="finding-evidence">`)
	b.WriteString(html.EscapeString(match))
	b.WriteString(`</mark>`)
	b.WriteString(html.EscapeString(after))
	return template.HTML(b.String())
}

func highlightedMatches(input string, re *regexp.Regexp) template.HTML {
	if input == "" || re == nil {
		return template.HTML(html.EscapeString(input))
	}
	spans := re.FindAllStringIndex(input, 20)
	if len(spans) == 0 {
		return template.HTML(html.EscapeString(input))
	}
	var b strings.Builder
	pos := 0
	for _, span := range spans {
		start, end := span[0], span[1]
		if start < pos || start > len(input) || end > len(input) || start == end {
			continue
		}
		b.WriteString(html.EscapeString(input[pos:start]))
		b.WriteString(`<mark class="finding-hit">`)
		b.WriteString(html.EscapeString(input[start:end]))
		b.WriteString(`</mark>`)
		pos = end
	}
	b.WriteString(html.EscapeString(input[pos:]))
	return template.HTML(b.String())
}

func activeFinding(findings []FindingRow, activeFindingID string) *FindingRow {
	if activeFindingID == "" {
		return nil
	}
	for i := range findings {
		if findings[i].ID == activeFindingID {
			return &findings[i]
		}
	}
	return nil
}

func findingsForRule(findings []FindingRow, rule RuleRow, limit int) []FindingRow {
	var out []FindingRow
	for _, finding := range findings {
		if rule.Provider != "all" && finding.Provider != rule.Provider {
			continue
		}
		if rule.Provider == "all" || rule.ApplyAll {
			if finding.RuleName != "" && finding.RuleName == rule.Name {
				out = append(out, finding)
			}
		} else if finding.RuleID != "" && finding.RuleID == rule.ID {
			out = append(out, finding)
		} else if finding.RuleName != "" && finding.RuleName == rule.Name {
			out = append(out, finding)
		}
		if limit > 0 && len(out) >= limit {
			return out
		}
	}
	return out
}

func bestEvidenceSubstring(preview, snippet string) string {
	snippet = strings.TrimSpace(strings.ReplaceAll(snippet, "…", ""))
	if snippet == "" {
		return ""
	}
	direct := []string{
		snippet,
		strings.ReplaceAll(snippet, "\n", `\n`),
		strings.ReplaceAll(snippet, "\t", `\t`),
	}
	if q := strconv.Quote(snippet); len(q) >= 2 {
		direct = append(direct, q[1:len(q)-1])
	}
	for _, candidate := range direct {
		if strings.Contains(preview, candidate) {
			return candidate
		}
	}
	candidates := splitEvidenceCandidates(snippet)
	sort.Slice(candidates, func(i, j int) bool { return len(candidates[i]) > len(candidates[j]) })
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if len(c) < 24 {
			continue
		}
		forms := []string{c, strings.ReplaceAll(c, "\n", `\n`)}
		if q := strconv.Quote(c); len(q) >= 2 {
			forms = append(forms, q[1:len(q)-1])
		}
		for _, form := range forms {
			if strings.Contains(preview, form) {
				return form
			}
		}
	}
	return ""
}

func splitEvidenceCandidates(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\n' || r == '\r' || r == '\t' || r == '"' || r == '\'' || r == '`'
	})
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}
