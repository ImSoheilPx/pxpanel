package model

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestGenerateMtprotoSecretCanonical(t *testing.T) {
	// The @MTProxybot contract: exactly 32 characters in total, starting
	// with the ee prefix.
	s := GenerateMtprotoSecret()
	if len(s) != 32 || !strings.HasPrefix(s, "ee") {
		t.Fatalf("generated secret must be ee+30hex (32 chars), got %q", s)
	}
	if _, err := hex.DecodeString(s[2:]); err != nil {
		t.Fatalf("generated secret must be hex after the prefix: %v", err)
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

	// An empty client secret is left for the save path to fill: the heal
	// never mints identities for values the operator has not set.
	in := `{"fakeTlsDomain":"a.com","clients":[{"email":"x","secret":""}]}`
	if _, changed := HealMtprotoClientSecrets(in); changed {
		t.Fatal("the heal must not fill an empty client secret")
	}

	// A bare 32-hex secret gains the canonical "ee" prefix (the stored
	// FakeTLS form @MTProxybot accepts).
	in1 := `{"fakeTlsDomain":"a.com","clients":[{"email":"x","secret":"` + bare + `"}]}`
	out1, changed1 := HealMtprotoClientSecrets(in1)
	if !changed1 {
		t.Fatalf("a bare middle must gain the ee prefix, got %q", out1)
	}
	var parsed1 map[string]any
	if err := json.Unmarshal([]byte(out1), &parsed1); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	if got := parsed1["clients"].([]any)[0].(map[string]any)["secret"].(string); got != "ee"+bare[:30] {
		t.Fatalf("bare middle must heal to the 32-char canonical, got %q", got)
	}

	// A longer ee-prefixed payload is capped to the canonical 32-char form.
	in2 := `{"fakeTlsDomain":"a.com","clients":[{"email":"p","secret":"ee` + bare + `"}]}`
	if _, changed2 := HealMtprotoClientSecrets(in2); !changed2 {
		t.Fatalf("an over-long ee payload must be capped, got %q", in2)
	}
	out2 := out1 // the healed bare-middle settings for the idempotency check below

	// Healing is idempotent once every client secret is the stored form.
	if _, changed3 := HealMtprotoClientSecrets(out2); changed3 {
		t.Fatal("expected no change for already-healed client secrets")
	}

	// A legacy blob reduces to ee+middle: the domain tail is a read-time
	// derivation, never stored.
	own := "ee" + bare + hex.EncodeToString([]byte("b.com"))
	in4 := `{"fakeTlsDomain":"a.com","clients":[{"email":"y","secret":"` + own + `"}]}`
	out4, changed4 := HealMtprotoClientSecrets(in4)
	if !changed4 {
		t.Fatalf("a legacy blob must reduce to ee+middle, got %q", out4)
	}
	var parsed4 map[string]any
	if err := json.Unmarshal([]byte(out4), &parsed4); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	client4 := parsed4["clients"].([]any)[0].(map[string]any)
	if got := client4["secret"].(string); got != "ee"+bare[:30] {
		t.Fatalf("legacy blob must heal to the 32-char canonical, got %q", got)
	}
	if _, ok := client4["tlsDomain"]; ok {
		t.Fatalf("the heal must not write tlsDomain, got %q", client4["tlsDomain"])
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
