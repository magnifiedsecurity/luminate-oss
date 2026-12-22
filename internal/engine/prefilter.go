package engine

import (
	"regexp/syntax"
	"strings"
	"unicode"
)

// A prefilter can only rule a pattern out. Candidates always go through
// regexp on the original bytes, preserving case, offsets and match order.
type prefilter func(*searchText) bool

// Index folded unigrams, bigrams and trigrams in one pass, independent of
// the number of rules. Hash collisions only cause extra regexp evaluations.
// Work on runes so malformed UTF-8 has the same semantics as Go regexp.
type searchText struct {
	original, folded   string
	grams              [256]uint64
	digitRun, tokenRun int
}

func gram(a, b, c rune) uint16 {
	return uint16((uint32(a)*0x9e3779b1 ^ uint32(b)*0x85ebca77 ^ uint32(c)*0xc2b2ae3d) >> 18)
}

func (text *searchText) add(key uint16) {
	text.grams[key>>6] |= 1 << (key & 63)
}

func prepareText(data string) searchText {
	text := searchText{original: data}
	var digits, token int
	var a, b rune
	for _, r := range data {
		if r >= '0' && r <= '9' {
			digits++
			text.digitRun = max(text.digitRun, digits)
		} else {
			digits = 0
		}
		if tokenRune(r) {
			token++
			text.tokenRun = max(text.tokenRun, token)
		} else {
			token = 0
		}
		c := foldRune(r)
		text.add(gram(0, 0, c))
		text.add(gram(0, b, c))
		text.add(gram(a, b, c))
		a, b = b, c
	}
	return text
}

func tokenRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '_' || r == '-'
}

func tokenClass(ranges []rune) bool {
	for i := 0; i < len(ranges); i += 2 {
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			if !tokenRune(r) {
				return false
			}
		}
	}
	return true
}

// Use the smallest rune in the same SimpleFold cycle as Go regexp. In
// particular, ordinary lowercasing would miss long s, final sigma, etc.
func foldRune(r rune) rune {
	if r <= unicode.MaxASCII {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		if next < r {
			return foldRune(next)
		}
	}
	return r
}

func compileFilter(pattern string) prefilter {
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return required(tree)
}

// nil means there's no cheap necessary condition. Optional subexpressions
// contribute nothing. For alternatives every branch must have a condition
// for it to be safe to skip the regexp.
func required(expr *syntax.Regexp) prefilter {
	switch expr.Op {
	case syntax.OpLiteral:
		var a, b rune
		var keys []uint16
		needle := string(expr.Rune)
		folded := expr.Flags&syntax.FoldCase != 0 || strings.ContainsRune(needle, unicode.ReplacementChar)
		if folded {
			needle = strings.Map(foldRune, needle)
		}
		for i, r := range expr.Rune {
			c := foldRune(r)
			if i >= 2 || i == len(expr.Rune)-1 {
				keys = append(keys, gram(a, b, c))
			}
			a, b = b, c
		}
		return func(text *searchText) bool {
			for _, key := range keys {
				if text.grams[key>>6]&(1<<(key&63)) == 0 {
					return false
				}
			}
			// Short literals already fit in a single gram. Only pay for
			// an exact substring check on longer candidates.
			if len(keys) <= 1 {
				return true
			}
			if !folded {
				return strings.Contains(text.original, needle)
			}
			if text.folded == "" {
				text.folded = strings.Map(foldRune, text.original)
			}
			return strings.Contains(text.folded, needle)
		}
	case syntax.OpCapture, syntax.OpPlus:
		return required(expr.Sub[0])
	case syntax.OpRepeat:
		if expr.Min == 0 {
			return nil
		}
		child := expr.Sub[0]
		if child.Op == syntax.OpCharClass && len(child.Rune) > 0 && child.Rune[0] >= '0' && child.Rune[len(child.Rune)-1] <= '9' {
			n := expr.Min
			return func(text *searchText) bool { return text.digitRun >= n }
		}
		if child.Op == syntax.OpCharClass && tokenClass(child.Rune) {
			n := expr.Min
			return func(text *searchText) bool { return text.tokenRun >= n }
		}
		return required(child)
	case syntax.OpConcat, syntax.OpAlternate:
		anyOf := expr.Op == syntax.OpAlternate
		var checks []prefilter
		for _, child := range expr.Sub {
			if check := required(child); check != nil {
				checks = append(checks, check)
			} else if anyOf {
				return nil
			}
		}
		switch len(checks) {
		case 0:
			return nil
		case 1:
			return checks[0]
		}
		return func(text *searchText) bool {
			for _, check := range checks {
				if check(text) == anyOf {
					return anyOf
				}
			}
			return !anyOf
		}
	}
	return nil
}
