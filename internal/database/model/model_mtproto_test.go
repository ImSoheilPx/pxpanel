package model

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestGenerateMtprotoSecretCanonical(t *testing.T) {
	// The @MTProxybot contract: exactly 32 hex characters, nothing else.
	s := GenerateMtprotoSecret()
	if len(s) != 32 {
		t.Fatalf("generated secret must be 32 chars, got %d (%q)", len(s), s)
	}
	if _, err := hex.DecodeString(s); err != nil {
		t.Fatalf("generated secret must be hex: %v", err)
	}
	// Two calls never collide.
	if s == GenerateMtprotoSecret() {
		t.Fatal("two generated secrets must differ")
	}
}

func TestValidMtprotoSecret(t *testing.T) {
	const good = "ee0123456789abcdef0123456789abcdef6578616d706c652e636f6d"
	for _, s := range []string{good, strings.ToUpper(good), "ee0123456789abcdef0123456789abcdef61", "7gEjRWeJq83vASNFZ4mrze9leGFtcGxlLmNvbQ"} {
		if !ValidMtprotoSecret(s) {
			t.Fatalf("mtg parses %q, so it must be valid", s)
		}
	}
	for _, s := range []string{"", "zz", "ee00", "dd0123456789abcdef0123456789abcdef6578616d706c652e636f6d", "ee0123456789abcdef0123456789abcdef", "7gEjRWeJq83vASNFZ4mrze9leGFtcGxlLmNvbQ==", "not a secret"} {
		if ValidMtprotoSecret(s) {
			t.Fatalf("mtg refuses %q, so it must be invalid", s)
		}
	}
}

func TestStripMtprotoInboundAdTag(t *testing.T) {
	in := `{"adTag":"0123456789abcdef0123456789abcdef","clients":[{"email":"a","adTag":"fedcba9876543210fedcba9876543210"}]}`
	out, changed := StripMtprotoInboundAdTag(in)
	if !changed {
		t.Fatal("expected the inbound-level adTag to be stripped")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := parsed["adTag"]; ok {
		t.Fatalf("adTag key must be removed, got %s", out)
	}
	clients := parsed["clients"].([]any)
	if clients[0].(map[string]any)["adTag"] != "fedcba9876543210fedcba9876543210" {
		t.Fatalf("client adTag must be preserved, got %s", out)
	}
	if _, changed2 := StripMtprotoInboundAdTag(out); changed2 {
		t.Fatal("second strip must be a no-op")
	}
}

func TestStripMtprotoInboundSecret(t *testing.T) {
	// A multi-client inbound that still carries a dead inbound-level secret has
	// it removed while the clients (and every other key) survive untouched.
	in := `{"fakeTlsDomain":"a.com","secret":"eedeadbeef","clients":[{"email":"x","secret":"eeaaaa"}]}`
	out, changed := StripMtprotoInboundSecret(in)
	if !changed {
		t.Fatal("expected the inbound-level secret to be stripped")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("stripped settings not valid json: %v", err)
	}
	if _, ok := parsed["secret"]; ok {
		t.Fatalf("inbound-level secret should be gone, got %q", out)
	}
	if parsed["fakeTlsDomain"] != "a.com" {
		t.Fatalf("fakeTlsDomain must survive, got %q", out)
	}
	clients, ok := parsed["clients"].([]any)
	if !ok || len(clients) != 1 {
		t.Fatalf("clients must survive untouched, got %q", out)
	}
	if clients[0].(map[string]any)["secret"] != "eeaaaa" {
		t.Fatalf("client secret must survive untouched, got %q", out)
	}

	// Nothing to strip when there is no inbound-level secret.
	if _, changed2 := StripMtprotoInboundSecret(out); changed2 {
		t.Fatal("expected no change when there is no inbound-level secret")
	}
	if _, changed3 := StripMtprotoInboundSecret(`{"clients":[]}`); changed3 {
		t.Fatal("expected no change for settings without a secret key")
	}
}

func TestHealMtprotoClientSecrets(t *testing.T) {
	// An empty client secret is filled with a fresh canonical 32-hex middle.
	in := `{"fakeTlsDomain":"a.com","clients":[{"email":"x","secret":""}]}`
	out, changed := HealMtprotoClientSecrets(in)
	if !changed {
		t.Fatal("expected an empty client secret to be filled")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	clients := parsed["clients"].([]any)
	got := clients[0].(map[string]any)["secret"].(string)
	if len(got) != 32 {
		t.Fatalf("filled client secret must be the canonical 32-hex, got %q", got)
	}
	if _, err := hex.DecodeString(got); err != nil {
		t.Fatalf("filled client secret must be hex: %v", err)
	}

	// Healing is idempotent once every client secret is canonical.
	if _, changed2 := HealMtprotoClientSecrets(out); changed2 {
		t.Fatal("expected no change for already-canonical client secrets")
	}

	// A legacy FakeTLS blob reduces to its middle; the fronting domain stays
	// the inbound-level fakeTlsDomain (a stale per-client tlsDomain must
	// never silently move the host away from the share link).
	own := "ee00112233445566778899aabbccddeeff" + hex.EncodeToString([]byte("b.com"))
	in3 := `{"fakeTlsDomain":"a.com","clients":[{"email":"y","secret":"` + own + `"}]}`
	out3, changed3 := HealMtprotoClientSecrets(in3)
	if !changed3 {
		t.Fatalf("a legacy blob must be normalised, got %q", out3)
	}
	var parsed3 map[string]any
	if err := json.Unmarshal([]byte(out3), &parsed3); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	client3 := parsed3["clients"].([]any)[0].(map[string]any)
	if got := client3["secret"].(string); got != "00112233445566778899aabbccddeeff" {
		t.Fatalf("legacy blob must reduce to its middle, got %q", got)
	}
	if _, ok := client3["tlsDomain"]; ok {
		t.Fatalf("the heal must not write tlsDomain, got %q", client3["tlsDomain"])
	}

	// A client that already carries a (stale) tlsDomain keeps the field as
	// data but the heal leaves it untouched.
	in4 := `{"fakeTlsDomain":"a.com","clients":[{"email":"z","secret":"` + own + `","tlsDomain":"c.com"}]}`
	out4, _ := HealMtprotoClientSecrets(in4)
	var parsed4 map[string]any
	if err := json.Unmarshal([]byte(out4), &parsed4); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	if got := parsed4["clients"].([]any)[0].(map[string]any)["tlsDomain"].(string); got != "c.com" {
		t.Fatalf("an existing tlsDomain must be kept, got %q", got)
	}

	// No clients array — nothing to heal.
	if _, changed5 := HealMtprotoClientSecrets(`{"fakeTlsDomain":"a.com"}`); changed5 {
		t.Fatal("expected no change when there are no clients")
	}
}
