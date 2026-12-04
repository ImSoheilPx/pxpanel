package job

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	logging "github.com/op/go-logging"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/dbtest"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	pxpanelLogger "github.com/ImSoheilPx/pxpanel/internal/logger"
	"github.com/ImSoheilPx/pxpanel/internal/xray"
)

// testInformHealthy is the flip switch the fault-injection receiver serves.
var testInformHealthy atomic.Bool

func initInformTestLogger() {
	loggerInitOnce.Do(func() { pxpanelLogger.InitLogger(logging.ERROR) })
}

// informLogLines returns what follows marker in every matching log line, oldest first.
func informLogLines(level, marker string) []string {
	initInformTestLogger()
	var lines []string
	logs := pxpanelLogger.GetLogs(10240, level)
	for i := len(logs) - 1; i >= 0; i-- {
		if _, text, found := strings.Cut(logs[i], marker); found {
			lines = append(lines, text)
		}
	}
	return lines
}

// routeExternalInformTo sends every notification to server, whatever public host the URI names.
func routeExternalInformTo(t *testing.T, server *httptest.Server) {
	t.Helper()
	old := externalInformClient
	externalInformClient = &http.Client{
		Timeout: externalInformTimeout,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
		}},
	}
	t.Cleanup(func() {
		externalInformClient.CloseIdleConnections()
		externalInformClient = old
	})
}

func enableExternalInform(t *testing.T, inform *externalTrafficInform, uri string, intervalSeconds int) {
	t.Helper()
	if err := inform.settingService.SetExternalTrafficInformEnable(true); err != nil {
		t.Fatal(err)
	}
	if err := inform.settingService.SetExternalTrafficInformURI(uri); err != nil {
		t.Fatal(err)
	}
	if intervalSeconds > 0 {
		row := model.Setting{Key: "externalTrafficInformInterval", Value: strconv.Itoa(intervalSeconds)}
		if err := database.GetDB().Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
}

type informReport struct {
	Clients []xray.ClientTraffic `json:"clientTraffics"`
	Traffic []xray.Traffic       `json:"inboundTraffics"`
}

// Deltas accumulate while the interval has not passed; the flush carries every
// tick since the previous send, summed per email and per tag (#7266).
func TestExternalInformSumsDeltasUntilTheIntervalPasses(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "pxpanel.db"))
	inform := new(externalTrafficInform)
	enableExternalInform(t, inform, "http://192.0.2.1/traffic", 60)
	reports := make(chan informReport, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report informReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
		}
		reports <- report
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	routeExternalInformTo(t, server)

	start := time.Now()
	first, uri := inform.collect(start, nil, []*xray.ClientTraffic{{Email: "x@test", Up: 1}})
	if first == nil || uri != "http://192.0.2.1/traffic" {
		t.Fatalf("the first batch was held back: batch=%v uri=%q", first, uri)
	}
	inform.deliver(first, uri)
	<-reports

	for _, tick := range []struct {
		after   time.Duration
		traffic []*xray.Traffic
		clients []*xray.ClientTraffic
	}{
		{5 * time.Second, []*xray.Traffic{{Tag: "shared", IsInbound: true, Up: 3}}, []*xray.ClientTraffic{{Email: "x@test", Up: 8}}},
		{10 * time.Second, []*xray.Traffic{{Tag: "shared", IsOutbound: true, Down: 4}}, []*xray.ClientTraffic{{Email: "x@test", Up: 6, Down: 2}, {Email: "y@test", Down: 9}}},
		{59 * time.Second, []*xray.Traffic{{Tag: "shared", IsInbound: true, Up: 2}}, nil},
	} {
		if batch, _ := inform.collect(start.Add(tick.after), tick.traffic, tick.clients); batch != nil {
			t.Fatalf("a batch was handed out %s into a 60s interval", tick.after)
		}
	}
	// An idle tick still flushes what the interval collected.
	batch, uri := inform.collect(start.Add(60*time.Second), nil, nil)
	if batch == nil {
		t.Fatal("no batch was due once the interval had passed")
	}
	inform.deliver(batch, uri)
	got := <-reports
	wantClients := []xray.ClientTraffic{{Email: "x@test", Up: 14, Down: 2}, {Email: "y@test", Down: 9}}
	wantTraffic := []xray.Traffic{{Tag: "shared", IsOutbound: true, Down: 4}, {Tag: "shared", IsInbound: true, Up: 5}}
	if len(got.Clients) != 2 || got.Clients[0] != wantClients[0] || got.Clients[1] != wantClients[1] {
		t.Errorf("client deltas = %+v, want %+v", got.Clients, wantClients)
	}
	if len(got.Traffic) != 2 || got.Traffic[0] != wantTraffic[0] || got.Traffic[1] != wantTraffic[1] {
		t.Errorf("tag deltas = %+v, want %+v", got.Traffic, wantTraffic)
	}
	if len(reports) != 0 {
		t.Errorf("%d extra reports were sent", len(reports))
	}
}

// The default interval keeps the old every-tick cadence even though each poll
// lands a few milliseconds after the whole second.
func TestExternalInformKeepsPaceWithTheAccountingPoll(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "pxpanel.db"))
	inform := new(externalTrafficInform)
	enableExternalInform(t, inform, "http://192.0.2.1/traffic", 0)
	base := time.Date(2026, 11, 29, 13, 38, 0, 0, time.UTC)
	for i, lateness := range []time.Duration{12 * time.Millisecond, 9 * time.Millisecond, 4 * time.Millisecond, 30 * time.Millisecond} {
		tick := base.Add(time.Duration(i)*5*time.Second + lateness)
		if batch, _ := inform.collect(tick, nil, []*xray.ClientTraffic{{Email: "x@test", Up: 1}}); batch == nil {
			t.Fatalf("poll %d at +%s was held back: the default interval must send on every poll", i+1, tick.Sub(base))
		}
	}
}

// Each batch is posted exactly once: a refused delivery is dropped, not retried,
// and a refusal is warned about once per episode with the reason, never the URI.
func TestExternalInformSendsAFailedBatchOnlyOnce(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "pxpanel.db"))
	inform := new(externalTrafficInform)
	enableExternalInform(t, inform, "http://192.0.2.1/traffic?token=synthetic-secret", 0)
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if !testInformHealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	routeExternalInformTo(t, server)
	const failed, resumed = "External traffic notification was not delivered: ", "External traffic notifications resumed after "
	failuresBefore, resumesBefore := len(informLogLines("WARNING", failed)), len(informLogLines("INFO", resumed))
	testInformHealthy.Store(false)
	t.Cleanup(func() { testInformHealthy.Store(false) })

	now := time.Now()
	for i, email := range []string{"first@test", "second@test", "third@test", "fourth@test"} {
		testInformHealthy.Store(i == 3)
		batch, uri := inform.collect(now.Add(time.Duration(i)*5*time.Second), nil, []*xray.ClientTraffic{{Email: email, Up: 1}})
		if batch == nil {
			t.Fatalf("batch %d was not due at the default 5s interval", i+1)
		}
		inform.deliver(batch, uri)
	}
	if len(bodies) != 4 {
		t.Fatalf("the receiver saw %d requests for 4 batches, want one each", len(bodies))
	}
	for i, email := range []string{"first@test", "second@test", "third@test", "fourth@test"} {
		var report informReport
		if err := json.Unmarshal([]byte(bodies[i]), &report); err != nil {
			t.Fatal(err)
		}
		if len(report.Clients) != 1 || report.Clients[0].Email != email || report.Clients[0].Up != 1 {
			t.Errorf("request %d carried %s, want only %s: a refused batch must not be sent again", i+1, bodies[i], email)
		}
	}
	failures := informLogLines("WARNING", failed)[failuresBefore:]
	if len(failures) != 1 || failures[0] != "the receiver answered HTTP 503" {
		t.Errorf("failure warnings = %q, want one naming HTTP 503", failures)
	}
	resumes := informLogLines("INFO", resumed)[resumesBefore:]
	if len(resumes) != 1 || resumes[0] != "3 undelivered batch(es)" {
		t.Errorf("recovery lines = %q, want one counting 3 undelivered batches", resumes)
	}
	for _, line := range pxpanelLogger.GetLogs(10240, "WARNING") {
		if strings.Contains(line, "synthetic-secret") {
			t.Errorf("a warning disclosed the URI's credential: %s", line)
		}
	}
}

// A private destination is refused at dial time, naming the address but not the path.
func TestExternalInformRefusesAPrivateDestinationAtDialTime(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "pxpanel.db"))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	inform := new(externalTrafficInform)
	enableExternalInform(t, inform, "http://"+listener.Addr().String()+"/traffic", 0)
	const failed = "External traffic notification was not delivered: "
	before := len(informLogLines("WARNING", failed))

	batch, uri := inform.collect(time.Now(), nil, []*xray.ClientTraffic{{Email: "x@test", Up: 1}})
	if batch == nil {
		t.Fatal("a well-formed URI must reach the dial-time check")
	}
	inform.deliver(batch, uri)
	reasons := informLogLines("WARNING", failed)[before:]
	if len(reasons) != 1 || !strings.Contains(reasons[0], "127.0.0.1") || strings.Contains(reasons[0], "/traffic") {
		t.Errorf("failure warnings = %q, want one naming the blocked address and not the URI", reasons)
	}
	if tcp, ok := listener.(*net.TCPListener); ok {
		_ = tcp.SetDeadline(time.Now().Add(100 * time.Millisecond))
	}
	if conn, err := listener.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("the notification dialed a loopback listener")
	}
}

// The account's disabled state drops any accumulated batch and clears the
// counters, so re-enabling later starts from an empty interval.
func TestExternalInformDisabledDropsThePendingBatch(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "pxpanel.db"))
	inform := new(externalTrafficInform)
	enableExternalInform(t, inform, "http://192.0.2.1/traffic", 3600)
	if _, uri := inform.collect(time.Now(), nil, []*xray.ClientTraffic{{Email: "x@test", Up: 1}}); uri == "" {
		t.Fatal("the first poll must return the configured URI even though the batch is held")
	}
	if err := inform.settingService.SetExternalTrafficInformEnable(false); err != nil {
		t.Fatal(err)
	}
	if batch, uri := inform.collect(time.Now().Add(5*time.Second), nil, nil); batch != nil || uri != "" {
		t.Fatalf("a disabled inform must answer nothing: batch=%v uri=%q", batch, uri)
	}
}

func TestExternalInformClient_HasDeadlines(t *testing.T) {
	if externalInformClient.Timeout <= 0 {
		t.Fatal("the traffic-notify client must carry a deadline")
	}
	if externalInformTimeout >= 5*time.Second {
		t.Errorf("the call budget (%v) must stay under the 5s traffic poll cadence", externalInformTimeout)
	}
}
