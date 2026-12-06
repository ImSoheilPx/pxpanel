package service

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
)

func TestMtprotoRoutesThroughXray(t *testing.T) {
	cases := map[string]struct {
		ib   *model.Inbound
		want bool
	}{
		"routed":      {&model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":true}`}, true},
		"off":         {&model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":false}`}, false},
		"absent":      {&model.Inbound{Protocol: model.MTProto, Settings: `{}`}, false},
		"non-mtproto": {&model.Inbound{Protocol: model.VLESS, Settings: `{"routeThroughXray":true}`}, false},
		"bad json":    {&model.Inbound{Protocol: model.MTProto, Settings: `{nope`}, false},
		"nil":         {nil, false},
	}
	for name, c := range cases {
		if got := mtprotoRoutesThroughXray(c.ib); got != c.want {
			t.Fatalf("%s: got %v want %v", name, got, c.want)
		}
	}
}

func routeXrayPortOf(t *testing.T, settings string) int {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(settings), &parsed); err != nil {
		t.Fatalf("settings not valid JSON: %v\n%s", err, settings)
	}
	return settingsRouteXrayPort(parsed)
}

func TestNormalizeMtprotoXrayPort(t *testing.T) {
	s := &InboundService{}

	// Non-mtproto inbounds are left alone.
	ib := &model.Inbound{Protocol: model.VLESS, Settings: `{"x":1}`}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if ib.Settings != `{"x":1}` {
		t.Fatalf("non-mtproto settings must be untouched, got %s", ib.Settings)
	}

	// Routing on with no existing port allocates a fresh one.
	ib = &model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":true}`}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if p := routeXrayPortOf(t, ib.Settings); p <= 0 {
		t.Fatalf("a routed inbound must get a port, got %d", p)
	}

	// On update, the stored port wins over both a missing and a client-echoed
	// value — the backend owns it, so no churn and no client override.
	ib = &model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":true,"routeXrayPort":99999}`}
	if err := s.normalizeMtprotoXrayPort(ib, `{"routeThroughXray":true,"routeXrayPort":51000}`); err != nil {
		t.Fatal(err)
	}
	if p := routeXrayPortOf(t, ib.Settings); p != 51000 {
		t.Fatalf("stored port must win, got %d", p)
	}

	// An already-present port (no old settings) is stable and not re-marshaled.
	const stable = `{"routeThroughXray":true,"routeXrayPort":52000}`
	ib = &model.Inbound{Protocol: model.MTProto, Settings: stable}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if ib.Settings != stable {
		t.Fatalf("stable settings must pass through untouched, got %s", ib.Settings)
	}

	// Turning routing off strips both the bridge port and the inert outbound.
	ib = &model.Inbound{Protocol: model.MTProto, Settings: `{"routeThroughXray":false,"routeXrayPort":53000,"outboundTag":"warp"}`}
	if err := s.normalizeMtprotoXrayPort(ib, ""); err != nil {
		t.Fatal(err)
	}
	if p := routeXrayPortOf(t, ib.Settings); p != 0 {
		t.Fatalf("disabling routing must drop the port, got %d", p)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed["outboundTag"]; ok {
		t.Fatalf("disabling routing must drop the inert outbound tag, got %s", ib.Settings)
	}
}

const hexTailExample = "6578616d706c652e636f6d" // hex("example.com")

func TestFillProtocolDefaultsMtproto(t *testing.T) {
	cs := &ClientService{}
	ib := &model.Inbound{Protocol: model.MTProto, Settings: `{"fakeTlsDomain":"example.com"}`}

	c := &model.Client{Email: "u"}
	if err := cs.fillProtocolDefaults(c, ib); err != nil {
		t.Fatal(err)
	}
	// A generated client secret is stored as the full FakeTLS blob over a
	// fresh middle, fronted by the inbound's domain.
	middle, err := hex.DecodeString(model.MtprotoClientMiddle(c.Secret))
	if err != nil || len(middle) != 16 {
		t.Fatalf("the generated secret must carry a 16-byte middle, got %q", c.Secret)
	}
	if c.Secret != model.MtprotoFakeTLSBlob(model.MtprotoClientMiddle(c.Secret), "example.com") {
		t.Fatalf("the generated secret must be the inbound-fronted blob, got %q", c.Secret)
	}

	// A value the operator provides keeps its middle verbatim: a full blob
	// fronted by the same domain is stored unchanged.
	const blobExample = "ee00112233445566778899aabbccddeeff" + hexTailExample
	pre := &model.Client{Email: "v", Secret: blobExample}
	if err := cs.fillProtocolDefaults(pre, ib); err != nil {
		t.Fatal(err)
	}
	if pre.Secret != blobExample {
		t.Fatalf("a provided blob fronting the inbound's domain must be kept, got %q", pre.Secret)
	}

	// The operator's flow of pasting "ee"+middle (no tail) gains the
	// inbound's domain tail without touching the middle.
	prefixed := &model.Client{Email: "t", Secret: "ee00112233445566778899aabbccddeeff"}
	if err := cs.fillProtocolDefaults(prefixed, ib); err != nil {
		t.Fatal(err)
	}
	if prefixed.Secret != "ee00112233445566778899aabbccddeeff"+hexTailExample {
		t.Fatalf("an ee-prefixed middle must gain the inbound's tail, got %q", prefixed.Secret)
	}

	// An unparseable value is rejected, never replaced.
	garbage := &model.Client{Email: "g", Secret: "eepreset"}
	if err := cs.fillProtocolDefaults(garbage, ib); err == nil {
		t.Fatal("an unparseable secret must be rejected, not replaced")
	}

	// Any other client gets a valid serving secret too.
	c2 := &model.Client{Email: "w"}
	if err := cs.fillProtocolDefaults(c2, &model.Inbound{Protocol: model.MTProto, Settings: `{}`}); err != nil {
		t.Fatal(err)
	}
	if model.MtprotoClientMiddle(c2.Secret) == "" {
		t.Fatalf("a domainless inbound still mints a usable secret, got %q", c2.Secret)
	}
	if want := model.MtprotoFakeTLSBlob(model.MtprotoClientMiddle(c2.Secret), ""); want != c2.Secret {
		t.Fatalf("a domainless inbound falls back to the default fronting host, got %q want %q", c2.Secret, want)
	}
}

func TestNormalizeMtprotoSecretHealsClients(t *testing.T) {
	s := &InboundService{}
	ib := &model.Inbound{Protocol: model.MTProto, Settings: `{"fakeTlsDomain":"a.com","secret":"eedeadbeef","clients":[{"email":"x","secret":""}]}`}
	s.normalizeMtprotoSecret(ib)

	var parsed map[string]any
	if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
		t.Fatalf("healed settings not valid json: %v", err)
	}
	if _, ok := parsed["secret"]; ok {
		t.Fatalf("the vestigial inbound-level secret must be stripped, got %q", ib.Settings)
	}
	clients := parsed["clients"].([]any)
	got := clients[0].(map[string]any)["secret"].(string)
	// The heal normalises shapes but never mints identities: an empty
	// client secret stays empty for the save path to fill.
	if got != "" {
		t.Fatalf("the heal must leave an empty client secret empty, got %q", got)
	}
}
