package model

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestEnsureMtprotoFakeTLSSecret(t *testing.T) {
	const domain = "example.com"
	domainHex := hex.EncodeToString([]byte(domain))

	// A bare 32-hex middle carried over from another plane is healed.
	bare := "00112233445566778899aabbccddeeff"
	got := EnsureMtprotoFakeTLSSecret(bare, domain)
	if got != "ee"+bare+domainHex {
		t.Fatalf("bare 32-hex secret must heal into the FakeTLS form, got %q", got)
	}

	// A valid FakeTLS blob is preserved verbatim.
	valid := "ee" + bare + domainHex
	if got := EnsureMtprotoFakeTLSSecret(valid, domain); got != valid {
		t.Fatalf("a valid FakeTLS secret must be preserved, got %q", got)
	}

	// Free-form and odd-length secrets are preserved (pre-existing behavior).
	for _, keep := range []string{"eepreset", "zz", ""} {
		if got := EnsureMtprotoFakeTLSSecret(keep, domain); got != keep {
			t.Fatalf("non-bare secret %q must be preserved, got %q", keep, got)
		}
	}

	// The default domain kicks in when the inbound has none.
	got = EnsureMtprotoFakeTLSSecret(bare, "")
	if !strings.HasSuffix(got, hex.EncodeToString([]byte("www.cloudflare.com"))) {
		t.Fatalf("empty domain must fall back to the default host, got %q", got)
	}
}
