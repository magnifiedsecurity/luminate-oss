package engine

import (
	"regexp"
	"strings"
)

// These ambiguities are specific to developer traffic. Check the candidate
// and its immediate syntax, without treating an entire prompt as trusted code.
var (
	moduleVersion = regexp.MustCompile(`@v[0-9]+\.[0-9]+\.[0-9]+-`)
	sessionUUID   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)
	memberCall    = regexp.MustCompile(`^[a-zA-Z_]\w*\.[a-zA-Z_]\w*$`)
	envReference  = regexp.MustCompile(`^(?:process\.env\.|import\.meta\.env\.|os\.environ\[|os\.Getenv\(|os\.getenv\(|getenv\(|System\.getenv\()`)
	gitWarning    = regexp.MustCompile("(?i)\\b(?:avoid|never|do not|don't|must not|should not)(?:\\s+(?:use|run|execute|running|using))?\\s+[\"'`]*$")
	importPrefix  = regexp.MustCompile(`(?:\b(?:import|from)\s*|\b(?:require|import)\s*\(\s*)["'][.\/]*$`)
	// A function call can end in ')+', and ordinary arithmetic can look
	// like nested repetition. Match these code forms, not arbitrary regexes.
	concatCall    = regexp.MustCompile(`[A-Za-z_]\w*\([^()]*\)[+*]$`)
	arithmetic    = regexp.MustCompile(`^\(\s*\w+\s+[+*]\s+\w+\s*\)[+*]$`)
	promptOptions = regexp.MustCompile(`(?i)^\s+(?:options?|files?|settings?|examples?)\b`)
)

func developerNoise(name, data string, start, end int, tag ActivitySpan) bool {
	match := data[start:end]
	// Restrict surrounding syntax to the same line and JSON field.
	lo, hi := max(0, start-160), min(len(data), end+160)
	if tag.Start <= start && tag.End >= end {
		lo, hi = max(lo, tag.Start), min(hi, tag.End)
	}
	before, after := data[lo:start], data[end:hi]
	before = before[strings.LastIndexByte(before, '\n')+1:]
	after, _, _ = strings.Cut(after, "\n")

	switch name {
	case "pii_email":
		// Go module cache paths such as toolchain@v0.0.1-go1.26.12.linux-amd64.
		return strings.HasSuffix(before, "/") && moduleVersion.MatchString(match)
	case "pii_ipv4_private":
		// A token or password mentioned in another field/line should not
		// turn a version number in source code into a private IP finding.
		return !hasSecurityTarget(strings.ToLower(before + match + after))
	case "pii_drivers_license", "pii_health_member_id":
		// Plain words after the label are common in prose and source.
		// Keep numeric and uppercase identifiers, including letter-only IDs.
		value := match[strings.LastIndexAny(match, " =:#\t\r\n")+1:]
		return !strings.ContainsAny(value, "0123456789") && value != strings.ToUpper(value)
	case "secret_password":
		return envReference.MatchString(assignedValue(match))
	case "secret_session_cookie":
		value := assignedValue(match)
		if strings.HasPrefix(after, "(") && memberCall.MatchString(value) {
			return true
		}
		// The proxy labels correlation fields as "session_id = ...".
		// A cookie in message text or a Cookie header is a separate signal.
		switch tag.Path {
		case "$.session_id", "$.client_metadata.session_id", "$.metadata.session_id":
			return start == tag.Start && end == tag.End && sessionUUID.MatchString(value)
		}
	case "secret_vault_token":
		return strings.HasPrefix(match, "s.") && strings.HasPrefix(after, "(") && memberCall.MatchString(match)
	case "vuln_redos":
		return (strings.ContainsAny(match, `",'`) && concatCall.MatchString(match)) || arithmetic.MatchString(match)
	case "vuln_path_traversal":
		if strings.HasSuffix(before, ".") && strings.HasPrefix(match, "..") {
			return true
		}
		return importPrefix.MatchString(before) && !sensitivePathTarget(strings.ToLower(match+after))
	case "cmd_destructive_git":
		// The built-in pattern is case-insensitive, but -d is the safe
		// (merged branches only) variant of the uppercase force-delete flag.
		if strings.HasSuffix(match, "-d") && strings.Contains(strings.ToLower(match), "branch") {
			return true
		}
		if strings.HasPrefix(tag.Path, "$.tools[") && strings.HasSuffix(tag.Path, ".description") {
			return true
		}
		return tag.Tool == "" && gitWarning.MatchString(before)
	case "injection_training_data_poison":
		// Avoid a partial word match on database updates.
		return strings.HasSuffix(strings.ToLower(match), "data") && strings.HasPrefix(strings.ToLower(after), "base")
	case "injection_system_prompt_leak":
		lower := strings.ToLower(match)
		return !strings.Contains(lower, "your ") && strings.HasSuffix(lower, "configuration") && promptOptions.MatchString(after)
	}
	return false
}
