package job

import (
	"testing"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/mtproto"
	"github.com/ImSoheilPx/pxpanel/internal/xray"
)

// The speed broadcast is the only thing the inbounds list shows for non-routed
// mtproto, so its shape decides whether the column flickers: every desired
// inbound needs a row on every tick, zero-delta windows included.

func inst(tag string) *mtproto.Instance {
	return &mtproto.Instance{Id: 1, Tag: tag}
}

// The Clients page speed column reads the same clientTraffics event shape the
// Xray/TUIC/node pollers emit; the mtg sidecar must present its per-client
// deltas under its own source key so no poller clobbers another.
func TestMtprotoClientSpeedPayloadTagsSourceAndWindow(t *testing.T) {
	traffics := []*xray.ClientTraffic{{Email: "tg@x", Up: 400, Down: 900}}

	payload := mtprotoClientSpeedPayload(traffics, 10*time.Second)
	if payload["clientTrafficSource"] != "mtproto" {
		t.Fatalf("source = %v, want mtproto", payload["clientTrafficSource"])
	}
	if payload["clientTrafficIntervalMs"] != int64(10_000) {
		t.Fatalf("intervalMs = %v, want 10000", payload["clientTrafficIntervalMs"])
	}
	rows, ok := payload["clientTraffics"].([]*xray.ClientTraffic)
	if !ok || len(rows) != 1 || rows[0].Email != "tg@x" || rows[0].Up != 400 || rows[0].Down != 900 {
		t.Fatalf("client rows = %#v", payload["clientTraffics"])
	}

	// A zero/negative window clamps to 1ms rather than dividing by zero.
	payload = mtprotoClientSpeedPayload(traffics, 0)
	if payload["clientTrafficIntervalMs"] != int64(1) {
		t.Fatalf("clamped intervalMs = %v, want 1", payload["clientTrafficIntervalMs"])
	}
}

func TestMtprotoSpeedSampleIntervalFallsBackToCadence(t *testing.T) {
	if got := mtprotoSpeedSampleInterval(time.Time{}, time.Now()); got != defaultMtprotoSpeedSampleInterval {
		t.Fatalf("first scrape interval = %v, want the cadence default", got)
	}
	earlier := time.Now().Add(-30 * time.Second)
	if got := mtprotoSpeedSampleInterval(earlier, time.Now()); got <= 25*time.Second || got >= 40*time.Second {
		t.Fatalf("measured interval = %v, want ~30s", got)
	}
	// A clock that did not advance (NTP step back) must not produce a negative
	// window either.
	now := time.Now()
	if got := mtprotoSpeedSampleInterval(now.Add(time.Second), now); got != defaultMtprotoSpeedSampleInterval {
		t.Fatalf("non-advancing clock interval = %v, want the cadence default", got)
	}
}

func TestMtprotoSpeedTrafficsIncludesIdleInbounds(t *testing.T) {
	desired := []mtproto.Instance{*inst("mt-1"), *inst("mt-2")}
	routed := map[string]bool{}
	up := map[string]int64{"mt-1": 2048}
	down := map[string]int64{"mt-1": 512}

	got := mtprotoSpeedTraffics(desired, routed, up, down)
	if len(got) != 2 {
		t.Fatalf("expected one row per desired inbound, got %d: %+v", len(got), got)
	}
	byTag := map[string]*struct {
		up   int64
		down int64
	}{}
	for _, tr := range got {
		byTag[tr.Tag] = &struct {
			up   int64
			down int64
		}{tr.Up, tr.Down}
	}
	if row := byTag["mt-1"]; row == nil || row.up != 2048 || row.down != 512 {
		t.Fatalf("delta row wrong: %+v", byTag["mt-1"])
	}
	if row := byTag["mt-2"]; row == nil || row.up != 0 || row.down != 0 {
		t.Fatalf("idle inbound must broadcast an explicit zero row, got %+v", byTag["mt-2"])
	}
}

func TestMtprotoSpeedTrafficsSkipsRoutedTags(t *testing.T) {
	desired := []mtproto.Instance{*inst("mt-routed"), *inst("mt-direct")}
	// The routed one still produced a rollup entry only if not excluded — the
	// job never rolls routed tags into inboundUp, so only the presence check
	// in the builder matters here.
	routed := map[string]bool{"mt-routed": true}
	up := map[string]int64{}
	down := map[string]int64{}

	got := mtprotoSpeedTraffics(desired, routed, up, down)
	if len(got) != 1 || got[0].Tag != "mt-direct" {
		t.Fatalf("routed tags must stay out of the mtproto speed payload, got %+v", got)
	}
}

func TestMtprotoSpeedTrafficsEmptyWhenNothingDesired(t *testing.T) {
	got := mtprotoSpeedTraffics(nil, map[string]bool{}, map[string]int64{}, map[string]int64{})
	if len(got) != 0 {
		t.Fatalf("an empty desired list must broadcast an empty array, got %+v", got)
	}
}
