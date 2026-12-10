package job

import (
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/mtproto"
)

// The speed broadcast is the only thing the inbounds list shows for non-routed
// mtproto, so its shape decides whether the column flickers: every desired
// inbound needs a row on every tick, zero-delta windows included.

func inst(tag string) *mtproto.Instance {
	return &mtproto.Instance{Id: 1, Tag: tag}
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
