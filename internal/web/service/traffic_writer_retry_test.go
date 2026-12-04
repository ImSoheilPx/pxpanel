package service

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/xray"

	"gorm.io/gorm"
)

// A failed traffic sample must come back once on the next tick: reading Xray's
// counters advanced the poll's baseline, so the batch it could not save is the
// only copy of those bytes (#7230).
func TestTrafficWriterRetriesFailedSampleOnNextTick(t *testing.T) {
	resetTrafficWriterForTest(t)
	StartTrafficWriter()

	var applies atomic.Int32
	firstErr := make(chan error, 1)
	go func() {
		firstErr <- submitTrafficWriteSampleBatch(func() error {
			applies.Add(1)
			return errors.New("injected sample write failure")
		})
	}()
	if err := waitTrafficWriterErr(t, firstErr); err == nil {
		t.Fatal("the failed sample must still report its error to the submitter")
	}
	if got := retriedTrafficSampleCount(); got != 1 {
		t.Fatalf("queued retries = %d, want 1", got)
	}

	// The next tick's sample: the writer must apply the queued retry first, so
	// the older deltas land before the newer ones.
	secondErr := make(chan error, 1)
	go func() {
		secondErr <- submitTrafficWriteSampleBatch(func() error {
			applies.Add(1)
			return nil
		})
	}()
	if err := waitTrafficWriterErr(t, secondErr); err != nil {
		t.Fatalf("second sample: %v", err)
	}
	if got := applies.Load(); got != 3 {
		t.Fatalf("applies = %d, want 3 (failed sample, its retry, next sample)", got)
	}
	if got := retriedTrafficSampleCount(); got != 0 {
		t.Fatalf("queued retries = %d, want 0 after the retry ran", got)
	}
}

// A sample that fails twice is dropped: one retry, never a loop.
func TestTrafficWriterDropsSampleAfterSecondFailure(t *testing.T) {
	resetTrafficWriterForTest(t)
	StartTrafficWriter()

	var applies atomic.Int32
	fail := make(chan error, 1)
	go func() {
		fail <- submitTrafficWriteSampleBatch(func() error {
			applies.Add(1)
			return errors.New("injected sample write failure")
		})
	}()
	if err := waitTrafficWriterErr(t, fail); err == nil {
		t.Fatal("the failed sample must report its error")
	}
	if got := retriedTrafficSampleCount(); got != 1 {
		t.Fatalf("queued retries = %d, want 1", got)
	}

	next := make(chan error, 1)
	go func() {
		next <- submitTrafficWriteSampleBatch(func() error {
			applies.Add(1)
			return errors.New("the retry fails too")
		})
	}()
	if err := waitTrafficWriterErr(t, next); err == nil {
		t.Fatal("the next sample must report its own error")
	}
	if got := applies.Load(); got != 3 {
		t.Fatalf("applies = %d, want 3 (sample, its failed retry, next sample)", got)
	}
	// The next sample's own first failure legitimately queued one retry; pump
	// the writer once so that retry applies (and is dropped after failing
	// again), then assert the queue settled to empty.
	pump := make(chan error, 1)
	go func() {
		pump <- submitTrafficWriteBackground(func() error { return nil })
	}()
	select {
	case <-pump:
	case <-time.After(time.Second):
		t.Fatal("timed out pumping the traffic writer")
	}
	deadline := time.Now().Add(2 * time.Second)
	for retriedTrafficSampleCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := retriedTrafficSampleCount(); got != 0 {
		t.Fatalf("queued retries = %d, want 0: a twice-failed sample must be dropped", got)
	}
}

// Only the periodic sample lane retries; a plain background write that fails is
// gone, exactly as before.
func TestTrafficWriterDoesNotRetryPlainBackgroundWrites(t *testing.T) {
	resetTrafficWriterForTest(t)
	StartTrafficWriter()

	errCh := make(chan error, 1)
	go func() {
		errCh <- submitTrafficWriteBackground(func() error {
			return errors.New("injected merge failure")
		})
	}()
	if err := waitTrafficWriterErr(t, errCh); err == nil {
		t.Fatal("the failed write must report its error")
	}
	if got := retriedTrafficSampleCount(); got != 0 {
		t.Fatalf("queued retries = %d, want 0 for a non-sample write", got)
	}
}

// The retry queue is bounded so a database that keeps failing cannot pile up a
// whole poll's traffic per tick without end.
func TestTrafficWriterRetryQueueIsBounded(t *testing.T) {
	resetTrafficWriterForTest(t)
	for range trafficWriterRetryQueueSize + 4 {
		requeueFailedTrafficSample(&trafficWriteRequest{apply: func() error { return nil }, done: make(chan error, 1), retryable: true})
	}
	if got := retriedTrafficSampleCount(); got != trafficWriterRetryQueueSize {
		t.Fatalf("queued retries = %d, want the cap %d", got, trafficWriterRetryQueueSize)
	}
}

// End to end: an injected client-traffic write failure inside AddTraffic leaves
// the sample queued, and the next tick's write applies it — the client's bytes
// are counted once, not lost (#7230).
func TestAddTrafficFailedSampleIsRetriedOnNextTick(t *testing.T) {
	initTrafficTestDB(t)
	resetTrafficWriterForTest(t)
	StartTrafficWriter()

	svc := &InboundService{}
	clients := []model.Client{{Email: "sample-retry@x", ID: "aaaaaaaa-0000-0000-0000-000000000401", Enable: true}}
	ib := mkInbound(t, 54201, model.VLESS, clientsSettings(t, clients))
	if err := (&ClientService{}).SyncInbound(nil, ib.Id, clients); err != nil {
		t.Fatalf("seed linkage: %v", err)
	}
	mkTraffic(t, ib.Id, clients[0].Email, 0, 0, 0, 0, true)

	const inject = "test:fail_sample_client_write"
	failures := atomic.Int32{}
	callback := database.GetDB().Callback().Raw()
	if err := callback.Before("gorm:raw").Register(inject, func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "UPDATE client_traffics SET up =") && failures.Add(1) == 1 {
			_ = tx.AddError(errors.New("injected client traffic write failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = callback.Remove(inject) })

	if _, _, err := svc.AddTraffic(
		[]*xray.Traffic{{Tag: ib.Tag, IsInbound: true, Up: 7}},
		[]*xray.ClientTraffic{{Email: clients[0].Email, Up: 7}},
	); err == nil {
		t.Fatal("the failing tick must report its error")
	}
	if got := retriedTrafficSampleCount(); got != 1 {
		t.Fatalf("queued retries after the failed tick = %d, want 1", got)
	}
	var after xray.ClientTraffic
	if err := database.GetDB().Where("email = ?", clients[0].Email).First(&after).Error; err != nil {
		t.Fatal(err)
	}
	if after.Up != 0 {
		t.Fatalf("a rolled-back sample must not land early: up = %d, want 0", after.Up)
	}

	// The next tick carries no traffic of its own; draining it applies the
	// queued retry.
	if _, _, err := svc.AddTraffic(nil, nil); err != nil {
		t.Fatalf("next tick: %v", err)
	}
	if got := retriedTrafficSampleCount(); got != 0 {
		t.Fatalf("queued retries = %d, want 0 once the next tick drained them", got)
	}
	if err := database.GetDB().Where("email = ?", clients[0].Email).First(&after).Error; err != nil {
		t.Fatal(err)
	}
	if after.Up != 7 {
		t.Fatalf("the retried sample must count its bytes: up = %d, want 7", after.Up)
	}
}

// waitTrafficWriterIdle waits until the consumer is parked on its select, so a
// test can queue work it wants observed in order.
func waitTrafficWriterIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		twMu.Lock()
		idle := len(twAdminQueue) == 0 && len(twBgQueue) == 0 && len(twRetryQueue) == 0
		twMu.Unlock()
		if idle {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("traffic writer did not go idle")
}
