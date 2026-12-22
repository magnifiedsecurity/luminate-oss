package engine

import (
	"crypto/sha256"
	"net"
	"strings"

	"luminate/internal/store"
)

// validateMatch decides whether a raw regex match should be KEPT as a finding.
//
// Regex-only detection produces heavy false positives on LLM-proxy traffic,
// which routinely carries source code, base64/hash blobs, and documentation.
// For rules whose values have a defined structure (a checksum or encoding),
// we re-check the match against that structure: a "credit card" that fails the
// Luhn check, or a "crypto address" that fails its base58/bech32 checksum, is
// noise, not a detection. Rules without a structural validator are kept as-is.
func validateMatch(rule store.Rule, data string, start, end int) bool {
	match := data[start:end]
	switch rule.Name {
	case "pii_ssn":
		return ssnValid(match)
	case "pii_credit_card":
		return luhnValid(digitsOnly(match))
	case "pii_ipv4_private":
		return ipv4Valid(match)
	case "pii_ipv6":
		return ipv6Valid(data, start, end)
	case "pii_iban":
		return ibanValid(match)
	case "pii_us_bank_routing":
		return abaValid(match)
	case "pii_crypto_address":
		return cryptoAddrValid(match)
	case "compliance_hipaa_npi":
		return npiValid(match)
	case "compliance_pci_cvv":
		return paymentContext(data, start, end)
	}
	return true
}

func ipv6Valid(data string, start, end int) bool {
	match := data[start:end]
	// The regex may otherwise retain an eight-group substring of a longer,
	// invalid colon/hex token. Require token boundaries before parsing.
	if start > 0 && isIPv6TokenByte(data[start-1]) || end < len(data) && isIPv6TokenByte(data[end]) {
		return false
	}
	ip := net.ParseIP(match)
	if ip == nil || ip.To4() != nil || !strings.Contains(match, ":") {
		return false
	}
	// Loopback, unspecified, multicast and link-local literals are ubiquitous
	// protocol/configuration constants rather than identifying PII.
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	// RFC 3849's 2001:db8::/32 block exists solely for documentation.
	docPrefix := net.ParseIP("2001:db8::")
	return !ip.Mask(net.CIDRMask(32, 128)).Equal(docPrefix)
}

func isIPv6TokenByte(b byte) bool {
	return b == ':' || b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func ssnValid(match string) bool {
	d := digitsOnly(match)
	if len(d) != 9 {
		return false
	}
	area, group, serial := d[:3], d[3:5], d[5:]
	if area == "000" || area == "666" || area[0] == '9' || group == "00" || serial == "0000" {
		return false
	}
	return d != "078051120" && d != "219099999"
}

func ipv4Valid(match string) bool {
	parts := strings.Split(match, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 3 {
			return false
		}
		n := 0
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

func npiValid(match string) bool {
	d := digitsOnly(match)
	if len(d) < 10 {
		return false
	}
	d = d[len(d)-10:]
	// The NPI check digit is Luhn over the 9-digit identifier with the
	// healthcare enumeration prefix 80840 prepended.
	return luhnValid("80840" + d)
}

func paymentContext(data string, start, end int) bool {
	lower := strings.ToLower(contextWindow(data, start, end, 180))
	for _, term := range []string{"card", "payment", "checkout", "billing", "authorization", "merchant", "pci", "pan"} {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// luhnValid reports whether s (digits only) passes the Luhn checksum used by
// payment card numbers.
func luhnValid(s string) bool {
	if len(s) < 12 {
		return false
	}
	sum := 0
	alt := false
	for i := len(s) - 1; i >= 0; i-- {
		d := int(s[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// ibanValid reports whether s passes the ISO 13616 mod-97 IBAN check.
func ibanValid(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	// Move the four-char country+check prefix to the end, then compute the
	// number (letters -> two digits, A=10..Z=35) mod 97, expecting 1.
	rearranged := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// abaValid reports whether the nine-digit routing number embedded in match
// passes the ABA checksum. The rule matches a labelled value (e.g.
// "routing: 021000021"); the label carries no digits, so the trailing nine
// digits are the routing number.
func abaValid(match string) bool {
	d := digitsOnly(match)
	if len(d) < 9 {
		return false
	}
	d = d[len(d)-9:]
	sum := 3*(int(d[0]-'0')+int(d[3]-'0')+int(d[6]-'0')) +
		7*(int(d[1]-'0')+int(d[4]-'0')+int(d[7]-'0')) +
		(int(d[2]-'0') + int(d[5]-'0') + int(d[8]-'0'))
	return sum%10 == 0
}

// cryptoAddrValid validates the three address forms the rule matches. Ethereum
// (0x + 40 hex) has no cheap checksum for the all-lowercase form and is already
// tightly constrained by the regex, so it is accepted. Bitcoin legacy (1.../3...)
// and bech32 (bc1...) carry checksums that reject the random base58/base64-looking
// blobs that cause the false positives.
func cryptoAddrValid(m string) bool {
	switch {
	case strings.HasPrefix(m, "0x"):
		return true
	case strings.HasPrefix(m, "bc1"):
		return bech32Valid(m)
	default:
		return base58CheckValid(m)
	}
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58CheckValid decodes a Base58Check string and verifies its 4-byte
// double-SHA256 checksum.
func base58CheckValid(s string) bool {
	dec, ok := base58Decode(s)
	if !ok || len(dec) < 5 {
		return false
	}
	payload := dec[:len(dec)-4]
	want := dec[len(dec)-4:]
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	for i := 0; i < 4; i++ {
		if second[i] != want[i] {
			return false
		}
	}
	return true
}

func base58Decode(s string) ([]byte, bool) {
	result := []byte{0}
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(base58Alphabet, s[i])
		if idx < 0 {
			return nil, false
		}
		carry := idx
		for j := len(result) - 1; j >= 0; j-- {
			carry += 58 * int(result[j])
			result[j] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			result = append([]byte{byte(carry & 0xff)}, result...)
			carry >>= 8
		}
	}
	// Restore leading zero bytes represented by leading '1's.
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	// Strip the single sentinel zero we seeded, then re-add real leading zeros.
	for len(result) > 1 && result[0] == 0 {
		result = result[1:]
	}
	out := make([]byte, zeros+len(result))
	copy(out[zeros:], result)
	return out, true
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Valid verifies the BIP173 bech32 polymod checksum (the human-readable
// part for mainnet addresses is "bc"). It does not validate the witness program,
// only that the string is a well-formed, checksum-valid bech32 encoding.
func bech32Valid(s string) bool {
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return false
	}
	hrp := s[:pos]
	data := s[pos+1:]
	values := make([]int, 0, len(data))
	for i := 0; i < len(data); i++ {
		idx := strings.IndexByte(bech32Charset, data[i])
		if idx < 0 {
			return false
		}
		values = append(values, idx)
	}
	return bech32Polymod(bech32HRPExpand(hrp, values)) == 1
}

func bech32HRPExpand(hrp string, data []int) []int {
	out := make([]int, 0, len(hrp)*2+1+len(data))
	for i := 0; i < len(hrp); i++ {
		out = append(out, int(hrp[i]>>5))
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, int(hrp[i]&31))
	}
	return append(out, data...)
}

func bech32Polymod(values []int) int {
	gen := []int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if (b>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}
