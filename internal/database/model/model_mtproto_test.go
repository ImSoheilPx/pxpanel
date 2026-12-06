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
	const bare = "00112233445566778899aabbccddeeff"
	wantBlob := "ee" + bare + hex.EncodeToString([]byte("a.com"))

	// An empty client secret is left for the save path to fill: the heal
	// never mints identities for values the operator has not set.
	in := `{"fakeTlsDomain":"a.com","clients":[{"email":"x","secret":""}]}`
	if _, changed := HealMtprotoClientSecrets(in); changed {
		t.Fatal("the heal must not fill an empty client secret")
	}

	// A bare 32-hex secret gains its FakeTLS wrapper around the inbound's
	// domain; the middle itself is preserved verbatim.
	in1 := `{"fakeTlsDomain":"a.com","clients":[{"email":"x","secret":"` + bare + `"}]}`
	out1, changed1 := HealMtprotoClientSecrets(in1)
	if !changed1 {
		t.Fatalf("a bare middle must gain its FakeTLS blob, got %q", out1)
	}
	var parsed1 map[string]any
	if err := json.Unmarshal([]byte(out1), &parsed1); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	if got := parsed1["clients"].([]any)[0].(map[string]any)["secret"].(string); got != wantBlob {
		t.Fatalf("bare middle must heal to the full blob, got %q", got)
	}

	// An ee-prefixed value with no domain tail keeps its middle and gains
	// the inbound's domain — exactly the operator flow of pasting "ee"+hex.
	in2 := `{"fakeTlsDomain":"a.com","clients":[{"email":"p","secret":"ee` + bare + `"}]}`
	out2, _ := HealMtprotoClientSecrets(in2)
	var parsed2 map[string]any
	if err := json.Unmarshal([]byte(out2), &parsed2); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	if got := parsed2["clients"].([]any)[0].(map[string]any)["secret"].(string); got != wantBlob {
		t.Fatalf("ee-prefixed middle must heal to the full blob, got %q", got)
	}

	// Healing is idempotent once every client secret is the stored blob.
	if _, changed3 := HealMtprotoClientSecrets(out1); changed3 {
		t.Fatal("expected no change for already-healed client secrets")
	}

	// A legacy blob with a foreign tail is re-fronted by the inbound-level
	// fakeTlsDomain (the domain authority); the middle is preserved.
	own := "ee" + bare + hex.EncodeToString([]byte("b.com"))
	in4 := `{"fakeTlsDomain":"a.com","clients":[{"email":"y","secret":"` + own + `"}]}`
	out4, changed4 := HealMtprotoClientSecrets(in4)
	if !changed4 {
		t.Fatalf("a foreign-tail blob must be re-fronted, got %q", out4)
	}
	var parsed4 map[string]any
	if err := json.Unmarshal([]byte(out4), &parsed4); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	client4 := parsed4["clients"].([]any)[0].(map[string]any)
	if got := client4["secret"].(string); got != wantBlob {
		t.Fatalf("legacy blob must heal to the inbound-fronted blob, got %q", got)
	}
	if _, ok := client4["tlsDomain"]; ok {
		t.Fatalf("the heal must not write tlsDomain, got %q", client4["tlsDomain"])
	}

	// Without an inbound-level domain the value's own tail is kept.
	in5 := `{"clients":[{"email":"w","secret":"` + own + `"}]}`
	out5, _ := HealMtprotoClientSecrets(in5)
	var parsed5 map[string]any
	if err := json.Unmarshal([]byte(out5), &parsed5); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	wantOwn := "ee" + bare + hex.EncodeToString([]byte("b.com"))
	if got := parsed5["clients"].([]any)[0].(map[string]any)["secret"].(string); got != wantOwn {
		t.Fatalf("the value's own tail is kept without an inbound domain, got %q", got)
	}

	// A client that already carries a (stale) tlsDomain keeps the field as
	// data but the heal leaves it untouched.
	in6 := `{"fakeTlsDomain":"a.com","clients":[{"email":"z","secret":"` + own + `","tlsDomain":"c.com"}]}`
	out6, _ := HealMtprotoClientSecrets(in6)
	var parsed6 map[string]any
	if err := json.Unmarshal([]byte(out6), &parsed6); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	if got := parsed6["clients"].([]any)[0].(map[string]any)["tlsDomain"].(string); got != "c.com" {
		t.Fatalf("an existing tlsDomain must be kept, got %q", got)
	}

	// No clients array — nothing to heal.
	if _, changed7 := HealMtprotoClientSecrets(`{"fakeTlsDomain":"a.com"}`); changed7 {
		t.Fatal("expected no change when there are no clients")
	}
}
