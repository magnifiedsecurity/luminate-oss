package engine

import (
	"testing"

	"luminate/internal/store"
)

func TestLuhnValid(t *testing.T) {
	valid := []string{
		"4242424242424242", // Visa test
		"4111111111111111", // Visa test
		"5555555555554444", // Mastercard test
		"378282246310005",  // Amex test
	}
	invalid := []string{
		"4242424242424241", // last digit wrong
		"1234567890123456",
		"0000000000000000", // passes Luhn but too short handled elsewhere; still 16 zeros -> valid, keep out of set
	}
	for _, s := range valid {
		if !luhnValid(s) {
			t.Errorf("luhnValid(%q) = false, want true", s)
		}
	}
	// drop the intentionally-tricky third entry
	for _, s := range invalid[:2] {
		if luhnValid(s) {
			t.Errorf("luhnValid(%q) = true, want false", s)
		}
	}
}

func TestIBANValid(t *testing.T) {
	valid := []string{
		"GB82WEST12345698765432",
		"DE89370400440532013000",
		"FR1420041010050500013M02606",
	}
	invalid := []string{
		"GB82WEST12345698765433", // check digits wrong
		"DE00370400440532013000",
		"XX00NOTANIBAN",
	}
	for _, s := range valid {
		if !ibanValid(s) {
			t.Errorf("ibanValid(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if ibanValid(s) {
			t.Errorf("ibanValid(%q) = true, want false", s)
		}
	}
}

func TestABAValid(t *testing.T) {
	// Real, checksum-valid routing numbers.
	if !abaValid("routing: 021000021") {
		t.Error("abaValid(021000021) = false, want true")
	}
	if !abaValid("ABA=011401533") {
		t.Error("abaValid(011401533) = false, want true")
	}
	if abaValid("RTN: 021000020") { // last digit off -> bad checksum
		t.Error("abaValid(021000020) = true, want false")
	}
}

func TestCryptoAddrValid(t *testing.T) {
	valid := []string{
		"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",         // BTC P2PKH (Satoshi genesis-ish)
		"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",         // BTC P2SH
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", // BIP173 example
		"0x52908400098527886E0F7030069857D2E4169EE7", // ETH
	}
	invalid := []string{
		"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3",         // BTC checksum wrong
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", // bech32 checksum wrong
		"3FZbgi29cpjq2GjdwV8eyHuJJnkLtktZc5abcdef",   // random base58-looking blob
	}
	for _, s := range valid {
		if !cryptoAddrValid(s) {
			t.Errorf("cryptoAddrValid(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if cryptoAddrValid(s) {
			t.Errorf("cryptoAddrValid(%q) = true, want false", s)
		}
	}
}

func TestValidateMatchRoutesByRule(t *testing.T) {
	// A rule without a validator is always kept.
	r := store.Rule{Name: "pii_email"}
	if !validateMatch(r, "a@b.com", 0, 7) {
		t.Error("validateMatch for unvalidated rule should keep the match")
	}
	// A card rule with a failing Luhn value is dropped.
	card := store.Rule{Name: "pii_credit_card"}
	data := "4242424242424241"
	if validateMatch(card, data, 0, len(data)) {
		t.Error("validateMatch should drop a card that fails Luhn")
	}
}

func TestSSNValidationRejectsUnassignedAndAdvertisingValues(t *testing.T) {
	for _, invalid := range []string{"000-12-3456", "666-12-3456", "900-12-3456", "123-00-4567", "123-45-0000", "078-05-1120"} {
		if ssnValid(invalid) {
			t.Errorf("ssnValid(%q) = true, want false", invalid)
		}
	}
	if !ssnValid("123-45-6789") {
		t.Error("ssnValid(123-45-6789) = false, want true")
	}
}

func TestIPv4AndNPIValidation(t *testing.T) {
	if !ipv4Valid("192.168.10.42") || ipv4Valid("192.168.999.42") {
		t.Error("IPv4 octet validation returned the wrong result")
	}
	if !npiValid("NPI: 1234567893") || npiValid("NPI: 1234567894") {
		t.Error("NPI Luhn validation returned the wrong result")
	}
}

func TestIPv6ValidationRejectsReservedAndPartialCandidates(t *testing.T) {
	for _, value := range []string{"::1", "::", "fe80::1", "ff02::1", "2001:db8::1"} {
		if ipv6Valid(value, 0, len(value)) {
			t.Errorf("ipv6Valid(%q) = true, want false", value)
		}
	}
	valid := "fd12:3456:789a:1::42"
	if !ipv6Valid(valid, 0, len(valid)) {
		t.Errorf("ipv6Valid(%q) = false, want true", valid)
	}
	partial := "a1:2:3:4:5:6:7:8:9"
	if ipv6Valid(partial, 1, len(partial)) {
		t.Error("IPv6 candidate touching a larger hex/colon token should be rejected")
	}
}

func TestCVVRequiresPaymentContext(t *testing.T) {
	withContext := "payment card security code: 123"
	start := len("payment ")
	if !paymentContext(withContext, start, len(withContext)) {
		t.Error("CVV in payment context should be retained")
	}
	withoutContext := "generic verification code: 123"
	if paymentContext(withoutContext, 0, len(withoutContext)) {
		t.Error("generic verification code should not be treated as a CVV")
	}
}

func TestLooksLikeRuleDefinitionGoStruct(t *testing.T) {
	// A match inside this project's own builtin.go rule literal must be suppressed.
	snippet := `name: "vuln_deserialization", pattern: (?i)pickle\.loads?, severity: "critical", enabled: true`
	if !looksLikeRuleDefinition(snippet) {
		t.Error("Go struct rule literal should be recognised as a rule definition")
	}
	if looksLikeRuleDefinition("please deserialize this pickle payload for me") {
		t.Error("ordinary prose should not be treated as a rule definition")
	}
}

func TestIsBenignEmail(t *testing.T) {
	if !isBenignEmail("noreply@anthropic.com") {
		t.Error("noreply@anthropic.com should be benign")
	}
	if !isBenignEmail("alice@example.com") {
		t.Error("example.com addresses should be benign")
	}
	if !isBenignEmail("git@gitlab.com") || !isBenignEmail("admin@example.invalid") || !isBenignEmail("tester@service.test") {
		t.Error("Git SSH and RFC-reserved addresses should be benign")
	}
	if isBenignEmail("victim@realcorp.io") {
		t.Error("a real address should not be benign")
	}
}
