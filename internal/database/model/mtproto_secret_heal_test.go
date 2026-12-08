package model

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestMtprotoClientMiddle(t *testing.T) {
	const bare = "00112233445566778899aabbccddeeff"
	const domain = "example.com"
	blob := "ee" + bare + hex.EncodeToString([]byte(domain))

	// The canonical 32-hex value is the identity: unchanged.
	if got := MtprotoClientMiddle(bare); got != bare {
		t.Fatalf("canonical 32-hex must be preserved, got %q", got)
	}

	// A legacy FakeTLS blob reduces to its middle.
	if got := MtprotoClientMiddle(blob); got != bare {
		t.Fatalf("legacy blob must reduce to its middle, got %q", got)
	}

	// A dd-tagged blob reduces to its middle too.
	if got := MtprotoClientMiddle("dd" + bare); got != bare {
		t.Fatalf("dd blob must reduce to its middle, got %q", got)
	}

	// Free-form and odd-length values carry no extractable middle: the
	// extractor reports "" and the save path rejects them — the panel never
	// silently mints a replacement for a value the operator typed.
	if got := MtprotoClientMiddle("eepreset"); got != "" {
		t.Fatalf("free-form text must yield no middle, got %q", got)
	}
	if got := MtprotoClientMiddle("ee0011"); got != "" {
		t.Fatalf("a too-short value must yield no middle, got %q", got)
	}
}

func TestGenerateMtprotoSecretIsEEPrefixed32Hex(t *testing.T) {
	// The @MTProxybot FakeTLS contract: the ee prefix plus 32 hex characters.
	got := GenerateMtprotoSecret()
	if len(got) != 34 || !strings.HasPrefix(got, "ee") {
		t.Fatalf("generated secret must be ee+32-hex, got %q", got)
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
	const bare = "00112233445566778899aabbccddeeff"
	if !ValidMtprotoClientSecret(bare) {
		t.Fatal("the canonical 32-hex value must validate")
	}
	if !ValidMtprotoClientSecret("ee" + bare + hex.EncodeToString([]byte("a.com"))) {
		t.Fatal("a legacy FakeTLS blob must validate")
	}
	if ValidMtprotoClientSecret("eepreset") {
		t.Fatal("free-form text must not validate")
	}
}
