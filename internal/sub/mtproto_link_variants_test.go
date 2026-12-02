package sub

import (
	"encoding/json"
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"
)

// The mtproto-c link secret must carry the transport prefix the serving core
// expects: a bare link against a classic-disabled core is refused as an
// unknown transport (the "proxy won't connect" report).
func TestMtprotoCSecretVariants(t *testing.T) {
	const bare = "00112233445566778899aabbccddeef1"
	const domain = "www.cloudflare.com"

	boolStr := func(v bool) string {
		if v {
			return "true"
		}
		return "false"
	}
	settings := func(modeTls, modeSecure, modeClassic bool) string {
		return `{"tlsDomain":"` + domain + `","clients":[{"email":"u","secret":"` + bare + `","modeTls":` +
			boolStr(modeTls) + `,"modeSecure":` + boolStr(modeSecure) +
			`,"modeClassic":` + boolStr(modeClassic) + `}]}`
	}

	inbound := func(modeTls, modeSecure, modeClassic bool) *model.Inbound {
		return &model.Inbound{
			Id:       7,
			Port:     8443,
			Protocol: defaults.ProtoMTProtoC,
			Settings: settings(modeTls, modeSecure, modeClassic),
		}
	}

	hexDomain := ""
	for _, c := range []byte(domain) {
		const hexDigits = "0123456789abcdef"
		hexDomain += string(hexDigits[c>>4]) + string(hexDigits[c&0x0f])
	}

	cases := []struct {
		name              string
		tls, sec, classic bool
		want              []string
	}{
		// FakeTLS wins when both tls and secure are enabled (telemt's own order).
		{"tls-only", true, false, false, []string{"ee" + bare + hexDomain}},
		{"secure-only", false, true, false, []string{"dd" + bare}},
		{"tls+secure", true, true, false, []string{"ee" + bare + hexDomain, "dd" + bare}},
		{"classic-only", false, false, true, []string{bare}},
	}
	for _, tc := range cases {
		got := mtprotoCSecretVariants(inbound(tc.tls, tc.sec, tc.classic), "u", bare)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
			}
		}
	}

	// A client missing from the settings falls back to the bare secret.
	if got := mtprotoCSecretVariants(inbound(true, false, false), "nobody", bare); len(got) != 1 || got[0] != bare {
		t.Fatalf("unknown client should fall back to the bare secret, got %v", got)
	}

	// Sanity: the settings JSON must parse (guards the struct tags).
	if !json.Valid([]byte(settings(true, false, false))) {
		t.Fatal("test settings JSON is invalid")
	}
}
