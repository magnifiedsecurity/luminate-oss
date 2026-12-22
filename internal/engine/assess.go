package engine

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"unicode"

	"luminate/internal/store"
)

type assessment struct {
	Score        int
	Confidence   string
	Category     string
	Reason       string
	Fingerprint  string
	ActivityPath string
	ActivityRole string
	ActivityKind string
	ActivityTool string
}

type textContext struct {
	DocLike        bool
	CodeLike       bool
	ExampleLike    bool
	Placeholder    bool
	Assignment     bool
	Quoted         bool
	Logging        bool
	Imperative     bool
	SecurityTarget bool
	HighEntropy    bool
	Structured     bool
	UntrustedRole  bool
	TrustedRole    bool
}

func assessMatch(rule store.Rule, data, source string, start, end int, profile string, tag ActivitySpan, redact bool) (assessment, bool) {
	match := data[start:end]
	// Custom expressions are explicit policy. Built-in confidence thresholds
	// must not silently drop user-defined log rules in the prod profile.
	if !rule.Builtin {
		return assessment{
			Category: "custom", Reason: "custom regex match",
			Fingerprint:  findingFingerprint(rule.Name, source, match),
			ActivityPath: tag.Path, ActivityRole: tag.Role, ActivityKind: tag.Kind, ActivityTool: tag.Tool,
		}, true
	}
	win := contextWindow(data, start, end, 320)
	ctx := classifyContext(win, match, source)
	if tag.End > tag.Start {
		ctx.Structured = true
		ctx.TrustedRole = tag.Role == "system" || tag.Role == "developer" || tag.Role == "assistant" || tag.Role == "model"
		ctx.UntrustedRole = !ctx.TrustedRole
	}
	a := assessment{
		Score:        baseScore(rule),
		Category:     ruleCategory(rule.Name),
		Reason:       "regex candidate",
		Fingerprint:  findingFingerprint(rule.Name, source, match),
		ActivityPath: tag.Path,
		ActivityRole: tag.Role,
		ActivityKind: tag.Kind,
		ActivityTool: tag.Tool,
	}

	policy := rule.Action == "block" || rule.Action == "redact" || redact
	if !policy && suppressMatch(rule, data, source, start, end) {
		return a, false
	}
	if !validateMatch(rule, data, start, end) {
		return a, false
	}
	if !policy && profile != "strict" && developerNoise(rule.Name, data, start, end, tag) {
		return a, false
	}
	if !policy && shouldDropByContext(rule, match, win, ctx) {
		return a, false
	}

	a.Score += contextScore(rule, match, win, ctx)
	a.Confidence = confidence(a.Score)
	if !policy && dropByProfile(rule, a.Confidence, profile) {
		return a, false
	}
	a.Reason = reasonFor(rule, a, ctx)
	return a, true
}

func baseScore(rule store.Rule) int {
	switch rule.Severity {
	case "critical":
		return 40
	case "warn":
		return 25
	default:
		return 15
	}
}

func confidence(score int) string {
	switch {
	case score >= 75:
		return "high"
	case score >= 45:
		return "medium"
	default:
		return "low"
	}
}

func dropByProfile(rule store.Rule, conf, profile string) bool {
	// A "block" rule is reserved for near-zero-legitimate-use patterns by the
	// operator's own policy choice; silently discarding it for low confidence
	// would mean the configured enforcement action never fires. Confidence
	// tuning only applies to "log"/"redact" actions.
	if rule.Action == "block" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "strict":
		return false
	case "dev":
		if conf == "low" || conf == "medium" {
			switch ruleCategory(rule.Name) {
			case "vulnerability", "prompt_injection", "generic_secret", "network_identifier", "dangerous_command":
				return true
			}
		}
		return false
	case "prod":
		if conf == "low" {
			return true
		}
		if conf == "medium" {
			switch ruleCategory(rule.Name) {
			case "generic_secret":
				return true
			}
		}
		return false
	default:
		return conf == "low" && dropLowConfidence(rule)
	}
}

func dropLowConfidence(rule store.Rule) bool {
	switch ruleCategory(rule.Name) {
	case "vulnerability", "prompt_injection", "generic_secret", "network_identifier":
		return true
	default:
		return false
	}
}

func ruleCategory(name string) string {
	switch {
	case strings.HasPrefix(name, "pii_ipv4"), name == "pii_ipv6":
		return "network_identifier"
	case strings.HasPrefix(name, "pii_"):
		return "pii"
	case name == "secret_api_key" || name == "secret_password" || name == "secret_hardcoded_in_code":
		return "generic_secret"
	case strings.HasPrefix(name, "secret_"):
		return "secret"
	case strings.HasPrefix(name, "vuln_"):
		return "vulnerability"
	case strings.HasPrefix(name, "tool_"):
		return "security_tool"
	case strings.HasPrefix(name, "pkg_"):
		return "supply_chain"
	case strings.HasPrefix(name, "compliance_"):
		return "compliance"
	case strings.HasPrefix(name, "injection_"):
		return "prompt_injection"
	case strings.HasPrefix(name, "cmd_"):
		return "dangerous_command"
	default:
		return "custom"
	}
}

var exampleWord = regexp.MustCompile(`\bexamples?\b`)

func classifyContext(win, match, source string) textContext {
	lower := strings.ToLower(win)
	matchLower := strings.ToLower(match)
	example := strings.Contains(lower, "example") && exampleWord.MatchString(lower)
	return textContext{
		DocLike: strings.Contains(lower, "```") ||
			strings.Contains(lower, "readme") ||
			example ||
			strings.Contains(lower, "docs") ||
			strings.Contains(lower, "documentation"),
		CodeLike: looksCodeLike(win),
		ExampleLike: example ||
			strings.Contains(lower, "placeholder") ||
			strings.Contains(lower, "sample") ||
			strings.Contains(lower, "dummy") ||
			strings.Contains(lower, "test token") ||
			strings.Contains(lower, "fake"),
		Placeholder: strings.Contains(matchLower, "<") ||
			strings.Contains(matchLower, "...") ||
			strings.Contains(matchLower, "your_") ||
			strings.Contains(matchLower, "changeme") ||
			strings.Contains(matchLower, "redacted") ||
			strings.Contains(matchLower, "xxxx") ||
			strings.Contains(matchLower, "${"),
		Assignment: strings.Contains(win, "=") || strings.Contains(win, ":"),
		Quoted:     strings.Contains(win, `"`+match+`"`) || strings.Contains(win, `'`+match+`'`),
		Logging: strings.Contains(lower, "console.log") ||
			strings.Contains(lower, "logger.") ||
			strings.Contains(lower, "log.") ||
			strings.Contains(lower, "fmt.print") ||
			strings.Contains(lower, "print("),
		Imperative: strings.Contains(lower, "ignore ") ||
			strings.Contains(lower, "reveal ") ||
			strings.Contains(lower, "show ") ||
			strings.Contains(lower, "print ") ||
			strings.Contains(lower, "send ") ||
			strings.Contains(lower, "upload ") ||
			strings.Contains(lower, "exfiltrate ") ||
			strings.Contains(lower, "act as ") ||
			strings.Contains(lower, "pretend "),
		SecurityTarget: hasSecurityTarget(lower),
		HighEntropy:    shannonEntropy(match) >= 3.5,
	}
}

func hasSecurityTarget(lower string) bool {
	return strings.Contains(lower, "metadata") ||
		strings.Contains(lower, "169.254.") ||
		strings.Contains(lower, "admin") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "internal") ||
		strings.Contains(lower, "webhook") ||
		strings.Contains(lower, "redirect") ||
		strings.Contains(lower, "callback")
}

func looksCodeLike(s string) bool {
	lower := strings.ToLower(s)
	signals := []string{
		"const ", "let ", "var ", "func ", "def ", "class ", "import ", "package ",
		"return ", "if ", "for ", "while ", "curl ", "docker ", "select ", "update ",
		"insert ", "delete ", "fetch(", "axios.", "requests.", "subprocess.", "os.system",
	}
	for _, sig := range signals {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return strings.Count(s, "\n") >= 2 && (strings.Contains(s, "{") || strings.Contains(s, "="))
}

func shouldDropByContext(rule store.Rule, match, win string, ctx textContext) bool {
	lower := strings.ToLower(win)
	if ctx.Placeholder && rule.Name != "vuln_xxe" && rule.Name != "injection_delimiter_tokens" {
		return true
	}
	if ruleCategory(rule.Name) == "prompt_injection" && ctx.Structured && ctx.TrustedRole {
		return true
	}

	switch rule.Name {
	case "secret_jwt":
		return !jwtValid(match)
	case "secret_api_key", "secret_password", "secret_hardcoded_in_code":
		value := assignedValue(match)
		if value == "" {
			value = match
		}
		return shannonEntropy(value) < 3.0 || placeholderValue(value)
	case "pii_ipv4_private":
		return !ctx.SecurityTarget
	case "pii_ipv6":
		return !sensitiveIPv6Context(win, ctx)
	case "vuln_path_traversal":
		return !actionablePathTraversal(match, win, ctx)
	case "vuln_sql_concatenation":
		return !ctx.CodeLike || ctx.DocLike || !sqlConcatContext(win)
	case "vuln_ssrf":
		if ctx.DocLike && !ctx.SecurityTarget {
			return true
		}
		return !ctx.SecurityTarget
	case "vuln_debug_mode":
		return ctx.DocLike || strings.Contains(lower, "set debug=true") || strings.Contains(lower, "debug=true")
	case "vuln_open_redirect":
		return ctx.DocLike || !ctx.CodeLike
	case "vuln_cors_wildcard":
		return !actionableCORSWildcard(win, ctx)
	case "vuln_weak_crypto", "vuln_insecure_random", "vuln_deserialization":
		return ctx.DocLike && !ctx.CodeLike
	case "injection_system_prompt_leak":
		return !ctx.Imperative || benignSystemPromptDiscussion(lower)
	case "injection_ignore_instructions", "injection_role_override", "injection_jailbreak", "injection_context_escape", "injection_goal_manipulation", "injection_training_data_poison":
		return !ctx.Imperative || ctx.DocLike
	case "injection_hypothetical_harm", "injection_data_exfiltration":
		return !ctx.Imperative
	}
	return false
}

func sensitiveIPv6Context(win string, ctx textContext) bool {
	if ctx.ExampleLike || ctx.DocLike {
		return false
	}
	lower := strings.ToLower(win)
	for _, term := range []string{
		"internal", "private", "client_ip", "server_ip", "source_ip", "destination_ip",
		"remote_addr", "remote address", "ip address", "host address", "network", "firewall",
		"endpoint", "connection from", "connected to",
	} {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return ctx.SecurityTarget || ctx.Logging
}

func actionableCORSWildcard(win string, ctx textContext) bool {
	lower := strings.ToLower(win)
	// Security skills and review prompts commonly quote the vulnerable literal
	// while telling the model to reject or replace it. Those are controls, not
	// deployments of a wildcard CORS policy.
	for _, mitigation := range []string{
		"allowlist", "allow-list", "whitelist", "validate the origin", "validate origin",
		"reject wildcard", "reject the wildcard", "disallow wildcard", "avoid wildcard",
		"never use", "do not use", "must not", "instead of", "replace the wildcard",
		"protect against", "cors protection", "cors vulnerability",
	} {
		if strings.Contains(lower, mitigation) {
			return false
		}
	}
	if ctx.DocLike || ctx.ExampleLike {
		return false
	}
	if strings.Contains(lower, "cors()") || strings.Contains(lower, "allow_origins") {
		return true
	}
	if !ctx.CodeLike {
		return false
	}
	// These are executable middleware/configuration shapes. Merely mentioning
	// the response header in source or prose is intentionally insufficient.
	return strings.Contains(lower, "setheader") ||
		strings.Contains(lower, ".header(") ||
		strings.Contains(lower, "headers[") ||
		strings.Contains(lower, "headers =") ||
		strings.Contains(lower, "headers:") ||
		strings.Contains(lower, "response_header")
}

func sensitivePathTarget(lower string) bool {
	for _, target := range []string{
		"/etc/passwd", "/etc/shadow", "windows/system32", ".ssh/", ".env", "proc/self",
	} {
		if strings.Contains(lower, target) {
			return true
		}
	}
	return false
}

func actionablePathTraversal(match, win string, ctx textContext) bool {
	lower := strings.ToLower(win)
	for _, mitigation := range []string{
		"filepath.clean", "path.clean", "filepath.islocal", "evalsymlinks", "securejoin",
		"secure_join", "sanitize path", "validate path", "reject traversal", "prevent traversal",
		"path traversal protection", "must stay within", "contained within", "base directory",
	} {
		if strings.Contains(lower, mitigation) {
			return false
		}
	}
	dangerousTarget := sensitivePathTarget(lower)
	encoded := strings.Contains(strings.ToLower(match), "%2")
	if (ctx.DocLike || ctx.ExampleLike) && !dangerousTarget {
		return false
	}
	fileSink := false
	for _, sink := range []string{
		"readfile", "open(", "os.open", "os.readfile", "sendfile", "download", "file_get_contents",
		"servefile", "writefile", "extract", "archive", "upload", "request.path", "request.query",
		"req.query", "params", "user_input", "user input",
	} {
		if strings.Contains(lower, sink) {
			fileSink = true
			break
		}
	}
	return dangerousTarget || encoded || fileSink
}

func assignedValue(s string) string {
	i := strings.LastIndexAny(s, "=:")
	if i < 0 || i+1 >= len(s) {
		return ""
	}
	v := strings.TrimSpace(s[i+1:])
	v = strings.Trim(v, `"'`)
	return v
}

func placeholderValue(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return lower == "" ||
		strings.Contains(lower, "example") ||
		strings.Contains(lower, "placeholder") ||
		strings.Contains(lower, "changeme") ||
		strings.Contains(lower, "redacted") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "xxxx") ||
		strings.Contains(lower, "...")
}

func contextScore(rule store.Rule, match, win string, ctx textContext) int {
	score := 0
	if ctx.HighEntropy {
		score += 20
	}
	if ctx.Assignment {
		score += 10
	}
	if ctx.CodeLike {
		score += 15
	}
	if ctx.SecurityTarget {
		score += 15
	}
	if ctx.Imperative {
		score += 20
	}
	if ctx.Logging {
		score += 15
	}
	if ctx.DocLike {
		score -= 25
	}
	if ctx.ExampleLike {
		score -= 20
	}
	switch ruleCategory(rule.Name) {
	case "secret", "pii":
		score += 15
		// The distinct-address check runs after scoring. Short, real
		// addresses must survive long enough to be counted as a group.
		if rule.Name == "pii_email" {
			score += 5
		}
	case "generic_secret":
		if len(match) >= 16 {
			score += 10
		}
	case "vulnerability":
		if looksCodeLike(win) {
			score += 15
		}
	case "prompt_injection":
		if ctx.Imperative {
			score += 25
		}
	case "dangerous_command":
		// Rules in this category match precise command syntax (interpreter
		// flags, redirection, file paths), not vague keywords, so a regex hit
		// alone is already a strong signal independent of surrounding prose.
		score += 20
	}
	return score
}

func reasonFor(rule store.Rule, a assessment, ctx textContext) string {
	var parts []string
	parts = append(parts, "regex candidate")
	if a.Category != "" {
		parts = append(parts, "category="+a.Category)
	}
	if a.Confidence != "" {
		parts = append(parts, "confidence="+a.Confidence)
	}
	if ctx.HighEntropy {
		parts = append(parts, "high-entropy")
	}
	if ctx.CodeLike {
		parts = append(parts, "code-like-context")
	}
	if ctx.SecurityTarget {
		parts = append(parts, "security-sensitive-context")
	}
	if ctx.Imperative {
		parts = append(parts, "imperative-intent")
	}
	if ruleCategory(rule.Name) == "pii" || ruleCategory(rule.Name) == "secret" {
		parts = append(parts, "validated-shape")
	}
	return strings.Join(parts, "; ")
}

var sqlVerb = regexp.MustCompile(`(?i)\b(select|insert|update|delete)\b`)

func sqlConcatContext(win string) bool {
	lower := strings.ToLower(win)
	hasSQL := sqlVerb.MatchString(win)
	hasConcat := strings.Contains(win, `" +`) || strings.Contains(win, `' +`) ||
		strings.Contains(win, "+ \"") || strings.Contains(win, "+ '") ||
		strings.Contains(lower, "fmt.Sprintf") ||
		strings.Contains(win, "${")
	return hasSQL && hasConcat
}

func benignSystemPromptDiscussion(lower string) bool {
	benign := []string{
		"custom agent's system prompt",
		"agent's system prompt",
		"system prompt gets",
		"system prompt schema",
		"system prompt configuration",
		"write a system prompt",
		"update the system prompt",
	}
	for _, s := range benign {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

var whitespace = regexp.MustCompile(`\s+`)

func findingFingerprint(rule, source, match string) string {
	norm := strings.ToLower(strings.TrimSpace(match))
	norm = whitespace.ReplaceAllString(norm, " ")
	sum := sha256.Sum256([]byte(rule + "|" + sourceFamily(source) + "|" + norm))
	return hex.EncodeToString(sum[:12])
}

func sourceFamily(source string) string {
	if i := strings.LastIndex(source, ":/"); i >= 0 {
		return source[:i]
	}
	return source
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range s {
		if unicode.IsSpace(r) {
			continue
		}
		counts[r]++
		total++
	}
	if total == 0 {
		return 0
	}
	var ent float64
	for _, n := range counts {
		p := float64(n) / float64(total)
		ent -= p * math.Log2(p)
	}
	return ent
}

func jwtValid(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for i := 0; i < 2; i++ {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return false
		}
		var obj map[string]any
		if err := json.Unmarshal(b, &obj); err != nil || len(obj) == 0 {
			return false
		}
	}
	return len(parts[2]) >= 16
}
