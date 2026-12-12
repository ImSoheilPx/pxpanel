package job

import (
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/logger"
	"github.com/ImSoheilPx/pxpanel/internal/mtproto"
	"github.com/ImSoheilPx/pxpanel/internal/web/service"
	"github.com/ImSoheilPx/pxpanel/internal/web/websocket"
	"github.com/ImSoheilPx/pxpanel/internal/xray"
)

// MtprotoJob reconciles the running mtg sidecar processes against the enabled
// mtproto inbounds in the database, restarts any that crashed, and folds the
// per-client traffic scraped from each mtg /stats endpoint into the usual client
// and inbound traffic accounting.
type MtprotoJob struct {
	inboundService service.InboundService

	// lastSpeedSample timestamps the previous per-client scrape so the client
	// speed payload can report the real delta window (the mtg counters are
	// cumulative; CollectTraffic diffs them against the previous call, whose
	// spacing is the cron cadence in the happy path but can stretch under load).
	lastSpeedSample time.Time
}

// NewMtprotoJob creates a new mtproto reconcile/traffic job instance.
func NewMtprotoJob() *MtprotoJob {
	return new(MtprotoJob)
}

// Run reconciles desired mtproto inbounds with running mtg processes and records
// per-client traffic deltas and online status.
func (j *MtprotoJob) Run() {
	desired, err := j.inboundService.DesiredMtprotoInstances()
	if err != nil {
		logger.Warning("mtproto job: get desired instances failed:", err)
		return
	}

	routedTags := make(map[string]bool)
	activeTags := make([]string, 0, len(desired))
	for _, inst := range desired {
		activeTags = append(activeTags, inst.Tag)
		if inst.RouteThroughXray {
			routedTags[inst.Tag] = true
		}
	}

	mgr := mtproto.GetManager()
	mgr.Reconcile(desired)

	deltas, onlineEmails := mgr.CollectTraffic()

	// A routed inbound's total is already metered through the Xray bridge by
	// xray_traffic_job, so only non-routed inbounds are rolled up here; per-client
	// deltas are always kept, since the bridge cannot tell mtproto users apart.
	clientTraffics := make([]*xray.ClientTraffic, 0, len(deltas))
	inboundUp := make(map[string]int64)
	inboundDown := make(map[string]int64)
	for _, d := range deltas {
		clientTraffics = append(clientTraffics, &xray.ClientTraffic{
			Email: d.Email,
			Up:    d.Up,
			Down:  d.Down,
		})
		if !routedTags[d.Tag] {
			inboundUp[d.Tag] += d.Up
			inboundDown[d.Tag] += d.Down
		}
	}

	traffics := make([]*xray.Traffic, 0, len(inboundUp))
	for tag, up := range inboundUp {
		traffics = append(traffics, &xray.Traffic{
			IsInbound: true,
			Tag:       tag,
			Up:        up,
			Down:      inboundDown[tag],
		})
	}

	if len(traffics) > 0 || len(clientTraffics) > 0 {
		if _, _, err := j.inboundService.AddTrafficSample(traffics, clientTraffics); err != nil {
			logger.Warning("mtproto job: add traffic failed:", err)
		}
	}

	// The mtg sidecar is invisible to the Xray stats the local speed poll
	// reads, so without this the inbounds list shows no live throughput for
	// mtproto. Same delta array the accounting just stored, scoped to the
	// mtproto tags on the client — the router merges it into its own speed
	// scope so neither source clobbers the other. Every tick broadcasts (an
	// empty array clears idle inbounds) so no stale rate outlives the traffic.
	if websocket.HasClients() {
		now := time.Now()
		websocket.BroadcastTraffic(map[string]any{"mtprotoTraffics": mtprotoSpeedTraffics(desired, routedTags, inboundUp, inboundDown)})
		// The Clients page builds its per-client Speed column from the same
		// clientTraffics event the Xray/TUIC/node pollers emit — an mtg sidecar
		// is invisible to all of them, so mtproto clients rendered "—" forever.
		// Same per-client deltas the accounting just stored, scoped to their own
		// source so neither poller clobbers another. Empty windows broadcast
		// nothing: an absent entry and a zero entry render identically.
		if len(clientTraffics) > 0 {
			websocket.BroadcastTraffic(mtprotoClientSpeedPayload(clientTraffics, mtprotoSpeedSampleInterval(j.lastSpeedSample, now)))
		}
		j.lastSpeedSample = now
	}

	j.inboundService.RefreshLocalOnlineClients(onlineEmails, activeTags)
}

func mtprotoSpeedSampleInterval(previous, current time.Time) time.Duration {
	if previous.IsZero() || !current.After(previous) {
		return defaultMtprotoSpeedSampleInterval
	}
	return current.Sub(previous)
}

// defaultMtprotoSpeedSampleInterval mirrors the cron cadence the job is
// registered with (web.go cadenceMtproto) — the fallback when the previous
// scrape time is unknown.
const defaultMtprotoSpeedSampleInterval = 10 * time.Second

func mtprotoClientSpeedPayload(clientTraffics []*xray.ClientTraffic, sampleInterval time.Duration) map[string]any {
	intervalMs := sampleInterval.Milliseconds()
	if intervalMs < 1 {
		intervalMs = 1
	}
	return map[string]any{
		"clientTraffics":          clientTraffics,
		"clientTrafficSource":     "mtproto",
		"clientTrafficIntervalMs": intervalMs,
	}
}

// mtprotoSpeedTraffics builds the WS speed payload for the inbounds list. Every
// non-routed desired inbound gets a row, zero-delta windows included: omitting
// the tags that moved no bytes in this window made the UI's speed flicker
// between a value and "—" on bursty traffic (a chat-heavy client produces
// alternating zero/non-zero 10s deltas). An idle window is an honest 0.0 B/s,
// not an absent row. Routed inbounds stay out — their speed is the Xray
// bridge's own metering, delivered by the xray traffic poll.
func mtprotoSpeedTraffics(
	desired []mtproto.Instance,
	routedTags map[string]bool,
	inboundUp map[string]int64,
	inboundDown map[string]int64,
) []*xray.Traffic {
	traffics := make([]*xray.Traffic, 0, len(desired))
	seen := make(map[string]bool, len(inboundUp))
	for tag, up := range inboundUp {
		traffics = append(traffics, &xray.Traffic{
			IsInbound: true,
			Tag:       tag,
			Up:        up,
			Down:      inboundDown[tag],
		})
		seen[tag] = true
	}
	for _, inst := range desired {
		if routedTags[inst.Tag] || seen[inst.Tag] {
			continue
		}
		traffics = append(traffics, &xray.Traffic{
			IsInbound: true,
			Tag:       inst.Tag,
			Up:        0,
			Down:      0,
		})
	}
	return traffics
}
