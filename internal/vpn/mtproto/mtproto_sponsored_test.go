package mtproto

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/defaults"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/xrayplane"
)

// The inbound-level sponsored channel (Telegram's ad_tag): the whole-inbound
// counterpart of the per-client tag. These tests pin the three properties the
// brief demands of it —
//
//   - sponsored ON  => [general].ad_tag rendered AND use_middle_proxy=true;
//   - sponsored OFF => neither key (a non-sponsored proxy keeps exactly the
//     config it has always rendered);
//   - the tag itself must be exactly 32 hex chars, lowercase-normalized.
//
// plus the per-client override layering on top and the Xray-side routing
// decision that must follow the same switch.

const mtprotoSponsoredTag = "0123456789abcdef0123456789abcdef"

// sponsoredFixture is a routable two-account inbound; the tests flip the
// inbound-level switch on it.
func sponsoredFixture(t *testing.T) (*model.Inbound, *mtprotoSettings) {
	t.Helper()
	inbound, settings := mtprotoRoutingFixture(t)
	// The routing fixture carries one disabled and one secret-less account, which
	// this file does not need; trim to the two usable ones for clearer assertions.
	settings.Clients = settings.Clients[:2]
	return inbound, settings
}

func sponsoredSettings(t *testing.T, settings *mtprotoSettings) *model.Inbound {
	t.Helper()
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	return &model.Inbound{Id: 7, Port: 8443, Tag: "inbound-8443", Protocol: defaults.ProtoMTProtoC, Settings: string(raw)}
}

// Sponsored ON: ad_tag lands in [general], the process moves to middle-proxy mode,
// and the egress goes direct. The tag is stored UPPERCASE on purpose: @MTProxybot
// tags are case-insensitive hex, and the stored form must normalize, not reject.
func TestMtprotoSponsoredTagRendersAdTagAndMiddleProxy(t *testing.T) {
	inbound, settings := sponsoredFixture(t)
	settings.AdtagEnable = true
	settings.Adtag = strings.ToUpper(mtprotoSponsoredTag)
	inbound = sponsoredSettings(t, settings)

	s := &MtprotoService{}
	parsed, err := s.parseSettings(inbound)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Adtag != mtprotoSponsoredTag {
		t.Errorf("parseSettings kept %q; want the lowercase-normalized %q", parsed.Adtag, mtprotoSponsoredTag)
	}

	cfg := s.buildServerConfig(inbound, parsed)
	general := tomlSection(cfg, "[general]")
	joined := strings.Join(general, "\n")
	if !strings.Contains(joined, `ad_tag = "`+mtprotoSponsoredTag+`"`) {
		t.Errorf("[general] lacks ad_tag = %q; got:\n%s", mtprotoSponsoredTag, joined)
	}
	if !strings.Contains(joined, "use_middle_proxy = true") {
		t.Errorf("[general] lacks use_middle_proxy = true; got:\n%s", joined)
	}
	if !strings.Contains(cfg, `type = "direct"`) {
		t.Error("sponsored inbound is not on a direct upstream: the middle-proxy session key cannot survive a socks hop")
	}
	// And the routing decision must agree with the config writer.
	if cfg2 := s.GetSocksConfig(inbound); cfg2 != nil {
		t.Error("sponsored inbound still got a paired Xray socks inbound")
	}
}

// Sponsored OFF: the exact config a non-sponsored proxy has always rendered —
// use_middle_proxy=false stays (the explicit default telemt must see), and there is
// NO ad_tag line for telemt to refuse.
func TestMtprotoNonSponsoredRendersNoAdTag(t *testing.T) {
	inbound, settings := sponsoredFixture(t)
	inbound = sponsoredSettings(t, settings)

	s := &MtprotoService{}
	parsed, err := s.parseSettings(inbound)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.buildServerConfig(inbound, parsed)
	if strings.Contains(cfg, "ad_tag") {
		t.Error("a non-sponsored inbound rendered an ad_tag line")
	}
	general := strings.Join(tomlSection(cfg, "[general]"), "\n")
	if !strings.Contains(general, "use_middle_proxy = false") {
		t.Errorf("[general] lacks use_middle_proxy = false; got:\n%s", general)
	}
	if strings.Contains(cfg, "[access.user_ad_tags]") {
		t.Error("a non-sponsored inbound rendered [access.user_ad_tags]")
	}
}

// A global tag with NO per-client tags: middle-proxy mode, the global tag in
// [general], and NO [access.user_ad_tags] section — an empty table would claim
// per-account overrides that do not exist. Every account inherits the global tag.
func TestMtprotoGlobalTagOnlyHasNoPerUserSection(t *testing.T) {
	inbound, settings := sponsoredFixture(t)
	settings.AdtagEnable = true
	settings.Adtag = mtprotoSponsoredTag
	inbound = sponsoredSettings(t, settings)

	s := &MtprotoService{}
	parsed, err := s.parseSettings(inbound)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.buildServerConfig(inbound, parsed)
	if !strings.Contains(cfg, `ad_tag = "`+mtprotoSponsoredTag+`"`) {
		t.Error("global-only sponsored inbound lost its ad_tag")
	}
	if strings.Contains(cfg, "[access.user_ad_tags]") {
		t.Error("an inbound with no per-client tags rendered [access.user_ad_tags]")
	}
	if !strings.Contains(cfg, "use_middle_proxy = true") {
		t.Error("the global tag did not switch the process to middle-proxy mode")
	}
}

// Layering: a global tag plus a per-client tag. The per-client tag is telemt's
// per-user override, so it must appear in [access.user_ad_tags] alongside the
// global default — and the section's presence must not disturb the [general] pair.
func TestMtprotoPerClientTagOverridesGlobalTag(t *testing.T) {
	inbound, settings := sponsoredFixture(t)
	settings.AdtagEnable = true
	settings.Adtag = mtprotoSponsoredTag
	// bob carries his own (uppercase, to pin the lowercase render); alice inherits.
	settings.Clients[1].AdtagEnable = true
	settings.Clients[1].Adtag = "FFFFFFFFEEEEEEeeddddddddcccccccc"
	inbound = sponsoredSettings(t, settings)

	s := &MtprotoService{}
	parsed, err := s.parseSettings(inbound)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.buildServerConfig(inbound, parsed)

	general := strings.Join(tomlSection(cfg, "[general]"), "\n")
	if !strings.Contains(general, `ad_tag = "`+mtprotoSponsoredTag+`"`) {
		t.Error("the global ad_tag vanished when a client carried its own tag")
	}
	if !strings.Contains(general, "use_middle_proxy = true") {
		t.Error("use_middle_proxy is not on with both tag layers present")
	}
	lines := tomlSection(cfg, "[access.user_ad_tags]")
	got := strings.Join(lines, "\n")
	if !strings.Contains(got, `"bob@t" = "ffffffffeeeeeeeeddddddddcccccccc"`) {
		t.Errorf("bob's own tag is missing from [access.user_ad_tags] (want lowercase-normalized); got:\n%s", got)
	}
	if strings.Contains(got, "alice@t") {
		t.Error("alice inherits the global tag and must have no per-user entry: an empty/derived value is not a valid tag")
	}
	if len(lines) != 1 {
		t.Errorf("[access.user_ad_tags] has %d entries, want 1 (only the override): %v", len(lines), lines)
	}
}

// The Xray side must follow the same switch through the registered relay reader:
// a global-tag inbound is not routed (GetSocksConfig returns nil), so the config
// build must inject no socks inbound for it either.
func TestMtprotoRelayReaderHidesGlobalTagFromXray(t *testing.T) {
	inbound, settings := sponsoredFixture(t)
	settings.AdtagEnable = true
	settings.Adtag = mtprotoSponsoredTag
	inbound = sponsoredSettings(t, settings)

	accounts, routed := xrayplane.RelayAccountsFor(string(defaults.ProtoMTProtoC), inbound)
	if routed {
		t.Error("RelayAccountsFor routed a global-tag inbound: the Xray build would inject a socks inbound telemt never dials")
	}
	if accounts != nil {
		t.Errorf("a not-routed inbound returned accounts: %v", accounts)
	}

	// And the non-sponsored twin still routes, with the same account list the
	// default reader has always produced (system account + both usable accounts).
	inbound2, settings2 := sponsoredFixture(t)
	inbound2 = sponsoredSettings(t, settings2)
	accounts2, routed2 := xrayplane.RelayAccountsFor(string(defaults.ProtoMTProtoC), inbound2)
	if !routed2 {
		t.Fatal("a non-sponsored inbound stopped routing through Xray")
	}
	want := map[string]bool{mtprotoSystemAccount: true, "alice@t": true, "bob@t": true}
	if len(accounts2) != len(want) {
		t.Fatalf("got %d socks accounts, want %d: %v", len(accounts2), len(want), accounts2)
	}
	for _, a := range accounts2 {
		if !want[a.User] || a.Pass != a.User {
			t.Errorf("unexpected socks account %+v", a)
		}
	}
}

// The 32-hex rule, through the validator the inbound save path uses.
func TestMtprotoSponsoredTagValidation(t *testing.T) {
	base := func(adtag string, enabled bool) string {
		return `{"modeClassic":true,"modeTls":true,"adtagEnable":` + boolJSON(enabled) + `,"adtag":` + jsonString(adtag) + `,"clients":[]}`
	}
	cases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{"valid 32-hex", base(mtprotoSponsoredTag, true), false},
		{"uppercase accepted (normalized downstream)", base(strings.ToUpper(mtprotoSponsoredTag), true), false},
		{"too short", base("0123456789abcdef", true), true},
		{"too long", base(mtprotoSponsoredTag+"00", true), true},
		{"not hex", base("zz23456789abcdef0123456789abcde", true), true},
		{"enabled without a tag", base("", true), true},
		{"garbage behind a disabled switch is left alone", base("not-a-tag", false), false},
		{"tag absent entirely", `{"modeClassic":true,"modeTls":true,"clients":[]}`, false},
		{"tag of the wrong json type", `{"modeClassic":true,"modeTls":true,"adtagEnable":true,"adtag":5,"clients":[]}`, true},
		{"switch of the wrong json type", `{"modeClassic":true,"modeTls":true,"adtagEnable":"yes","clients":[]}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSettings(tc.body)
			if tc.wantErr != (err != nil) {
				t.Errorf("ValidateSettings(%s) error = %v, wantErr %v", tc.body, err, tc.wantErr)
			}
		})
	}

	// Per-client tags: enabled-and-present must be 32 hex; enabled-and-blank stays
	// the legal "untagged" reading the per-client field has always had.
	clientBody := func(tag string) string {
		return `{"modeClassic":true,"modeTls":true,"clients":[{"email":"a","secret":"00112233445566778899aabbccddeeff","adtagEnable":true,"adtag":` + jsonString(tag) + `}]}`
	}
	if err := ValidateSettings(clientBody(mtprotoSponsoredTag)); err != nil {
		t.Errorf("valid per-client tag rejected: %v", err)
	}
	if err := ValidateSettings(clientBody("short")); err == nil {
		t.Error("short per-client tag accepted")
	}
	if err := ValidateSettings(clientBody("")); err != nil {
		t.Errorf("enabled-but-blank per-client tag refused; it has always meant untagged: %v", err)
	}
	// ...and an untagged client entry must not trip the check at all.
	if err := ValidateSettings(`{"modeClassic":true,"modeTls":true,"clients":[{"email":"a","secret":"00112233445566778899aabbccddeeff"}]}`); err != nil {
		t.Errorf("client without tag fields refused: %v", err)
	}
}

// The egress fingerprint must carry ad_tag, so a sponsored-channel swap restarts
// telemt instead of hot-reloading a [general] key it cannot apply.
func TestMtprotoEgressFingerprintCoversAdTag(t *testing.T) {
	on := "# Auto-generated by pxpanel\n[general]\nuse_middle_proxy = true\nad_tag = \"0123456789abcdef0123456789abcdef\"\n\n[[upstreams]]\ntype = \"direct\"\n\n[access.users]\n"
	swapped := strings.Replace(on, mtprotoSponsoredTag, "ffffffffeeeeeeeeddddddddcccccccc", 1)
	off := "# Auto-generated by pxpanel\n[general]\nuse_middle_proxy = false\n\n[[upstreams]]\ntype = \"socks5\"\n\n[access.users]\n"

	if egressConfig(on) != egressConfig(swapped) {
		t.Error("a sponsored-channel swap does not change the egress fingerprint: telemt would keep crediting the old channel")
	}
	if egressConfig(on) == egressConfig(off) {
		t.Error("the sponsored/non-sponsored configs share an egress fingerprint")
	}
	if !strings.Contains(egressConfig(on), "ad_tag =") {
		t.Errorf("egressConfig dropped the ad_tag line: %q", egressConfig(on))
	}
}

func boolJSON(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func jsonString(s string) string {
	bs, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(bs)
}
