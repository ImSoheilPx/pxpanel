package mtprotoweb

import "testing"

// The two spec vectors for the bridge URL capability.
func TestBridgeCapabilitySpecVectors(t *testing.T) {
	cases := []struct {
		host   string
		secret string
		want   string
	}{
		{
			"proxy.example.com",
			"000102030405060708090a0b0c0d0e0f",
			"MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk",
		},
		{
			"proxy.example.com",
			"dd000102030405060708090a0b0c0d0e0f",
			"IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA",
		},
	}
	for _, tc := range cases {
		got, err := CapabilityFromHex(tc.host, tc.secret)
		if err != nil {
			t.Fatalf("CapabilityFromHex(%q, %q): %v", tc.host, tc.secret, err)
		}
		if got != tc.want {
			t.Errorf("capability(%q, %q) = %q, want %q", tc.host, tc.secret, got, tc.want)
		}
		if !CanonicalTokenShape(got) {
			t.Errorf("capability %q is not canonical 43-char base64url", got)
		}
	}
}

// The dd byte stays part of the HMAC key: the two vectors above must differ.
func TestDDPrefixChangesTheCapability(t *testing.T) {
	plain, _ := CapabilityFromHex("proxy.example.com", "000102030405060708090a0b0c0d0e0f")
	dd, _ := CapabilityFromHex("proxy.example.com", "dd000102030405060708090a0b0c0d0e0f")
	if plain == dd {
		t.Fatal("dd prefix did not change the derived capability")
	}
}

func TestCapabilityFromHexRejectsBadSecrets(t *testing.T) {
	for _, bad := range []string{"", "nothex", "000", "0g"} {
		if _, err := CapabilityFromHex("proxy.example.com", bad); err == nil {
			t.Errorf("CapabilityFromHex accepted %q", bad)
		}
	}
}

// TestBridgeContextIsFrozen pins the domain-separation label: renaming it
// would invalidate every issued bridge URL.
func TestBridgeContextIsFrozen(t *testing.T) {
	if capabilityContextLabel != "tdesktop-web-proxy-bridge-v1\n" {
		t.Fatalf("capability label changed: %q", capabilityContextLabel)
	}
}

func TestCanonicalTokenShape(t *testing.T) {
	valid := tokenEncoding.EncodeToString(make([]byte, TokenSize))
	if len(valid) != 43 {
		t.Fatalf("token length = %d, want 43", len(valid))
	}
	if !CanonicalTokenShape(valid) {
		t.Fatal("a canonical token was rejected")
	}
	for _, bad := range []string{"", valid + "x", valid[:42], "A+B/C==" + valid[36:], valid[:40] + "a b" + valid[43:]} {
		if CanonicalTokenShape(bad) {
			t.Errorf("CanonicalTokenShape accepted %q", bad)
		}
	}
}

func TestTokenEqual(t *testing.T) {
	a := newToken()
	if !tokenEqual(a, a) {
		t.Fatal("tokenEqual(a, a) = false")
	}
	b := newToken()
	if tokenEqual(a, b) {
		t.Fatal("tokenEqual compared two different tokens as equal")
	}
	if tokenEqual(a, "") || tokenEqual("", a) {
		t.Fatal("tokenEqual accepted a malformed token")
	}
}

func TestNewTokenIsCanonical(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		tok := newToken()
		if !CanonicalTokenShape(tok) {
			t.Fatalf("newToken produced %q", tok)
		}
		if seen[tok] {
			t.Fatalf("newToken repeated %q", tok)
		}
		seen[tok] = true
	}
}
