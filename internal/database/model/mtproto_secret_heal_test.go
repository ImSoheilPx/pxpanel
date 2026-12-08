package model

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestMtprotoClientMiddle(t *testing.T) {
	const identity = "00112233445566778899aabbccddee"
	const domain = "example.com"
	blob := "ee" + identity + hex.EncodeToString([]byte(domain))

	// The canonical ee+30-hex value is the identity: unchanged.
	if got := MtprotoClientMiddle("ee" + identity); got != identity {
		t.Fatalf("canonical ee+30-hex must be preserved, got %q", got)
	}

	// A longer hex payload reduces to its 30-hex identity.
	if got := MtprotoClientMiddle("00112233445566778899aabbccddeeff"); got != identity {
		t.Fatalf("a longer payload must reduce to the 30-hex identity, got %q", got)
	}

	// A legacy FakeTLS blob reduces to its identity.
	if got := MtprotoClientMiddle(blob); got != identity {
		t.Fatalf("legacy blob must reduce to its identity, got %q", got)
	}

	// A dd-tagged value reduces to its identity too.
	if got := MtprotoClientMiddle("dd" + identity); got != identity {
		t.Fatalf("dd value must reduce to its identity, got %q", got)
	}

	// Free-form and odd-length values carry no identity: the extractor
	// reports "" and the save path rejects them — the panel never silently
	// mints a replacement for a value the operator typed.
	if got := MtprotoClientMiddle("eepreset"); got != "" {
		t.Fatalf("free-form text must yield no identity, got %q", got)
	}
	if got := MtprotoClientMiddle("ee0011"); got != "" {
		t.Fatalf("a too-short value must yield no identity, got %q", got)
	}
}

func TestGenerateMtprotoSecretIsEEPrefixed32Hex(t *testing.T) {
	// The @MTProxybot contract: 32 characters in total, starting with ee.
	got := GenerateMtprotoSecret()
	if len(got) != 32 || !strings.HasPrefix(got, "ee") {
		t.Fatalf("generated secret must be ee+30hex (32 chars), got %q", got)
	}
	if _, err := hex.DecodeString(got[2:]); err != nil {
		t.Fatalf("generated secret must be hex after the prefix, got %q", got)
	}
}

func TestMtprotoFakeTLSBlob(t *testing.T) {
	const bare = "00112233445566778899aabbccddeeff"
	blob := MtprotoFakeTLSBlob(bare, "example.com")
	if want := "ee" + bare + hex.EncodeToString([]byte("example.com")); blob != want {
		t.Fatalf("blob derivation mismatch: got %q want %q", blob, want)
	}
	// The empty domain falls back to the default fronting host.
	if got := MtprotoFakeTLSBlob(bare, ""); got != "ee"+bare+hex.EncodeToString([]byte("www.cloudflare.com")) {
		t.Fatalf("empty domain must fall back to the default host, got %q", got)
	}
}

func TestValidMtprotoClientSecret(t *testing.T) {
	// The canonical stored value: the ee prefix plus a 30-hex payload,
	// exactly 32 characters in total.
	const canonical = "ee00112233445566778899aabbccddee"
	if !ValidMtprotoClientSecret(canonical) {
		t.Fatal("the canonical 32-character ee value must validate")
	}
	if !ValidMtprotoClientSecret("00112233445566778899aabbccddeeddee") {
		t.Fatal("a legacy bare payload must validate")
	}
	if !ValidMtprotoClientSecret("ee" + "00112233445566778899aabbccddeeddee" + hex.EncodeToString([]byte("a.com"))) {
		t.Fatal("a legacy FakeTLS blob must validate")
	}
	if ValidMtprotoClientSecret("eepreset") {
		t.Fatal("free-form text must not validate")
	}
}

func TestMtprotoNormalizeClientSecretCanonical(t *testing.T) {
	// The canonical stored value: the ee prefix plus a 30-hex payload,
	// exactly 32 characters in total.
	got, err := MtprotoNormalizeClientSecret("ee00112233445566778899aabbccddee")
	if err != nil || got != "ee00112233445566778899aabbccddee" {
		t.Fatalf("canonical form must pass through: %q %v", got, err)
	}
	// A bare hex payload is fronted by the ee prefix and capped at 30.
	got, _ = MtprotoNormalizeClientSecret("00112233445566778899aabbccddeeddee")
	if got != "ee00112233445566778899aabbccddee" || len(got) != 32 {
		t.Fatalf("bare payload must become the 32-char canonical, got %q", got)
	}
	// A dd value reduces to the same canonical identity.
	got, _ = MtprotoNormalizeClientSecret("dd00112233445566778899aabbccddeeddee")
	if got != "ee00112233445566778899aabbccddee" {
		t.Fatalf("dd payload must reduce to the canonical, got %q", got)
	}
	// The serving blob = the canonical + the domain's hex tail.
	want := "ee00112233445566778899aabbccddee" + hex.EncodeToString([]byte("example.com"))
	if blob := MtprotoServingSecret("ee00112233445566778899aabbccddee", "example.com"); blob != want {
		t.Fatalf("serving blob must append the domain tail, got %q", blob)
	}
	if _, err := MtprotoNormalizeClientSecret("not-a-secret"); err == nil {
		t.Fatal("unparseable values must be errors")
	}
}
