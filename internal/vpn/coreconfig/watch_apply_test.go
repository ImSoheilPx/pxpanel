package coreconfig

import (
	"sync/atomic"
	"testing"
	"time"
)

// WatchApply is the decision half of apply-and-watch; these run without a DB.
// The window/tick are parameterised so the tests stay in milliseconds. The
// RemoveOverride round-trip lives with the DB-backed tests (linux+cgo) in
// coreconfig_db_test.go, since its storage is a settings row.

func TestWatchApplyHealthyImmediately(t *testing.T) {
	if !WatchApply(func() bool { return true }, 200*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond) {
		t.Fatal("healthy probe must return true")
	}
}

func TestWatchApplyNeverHealthy(t *testing.T) {
	if WatchApply(func() bool { return false }, 60*time.Millisecond, 10*time.Millisecond, 15*time.Millisecond) {
		t.Fatal("dead probe must return false")
	}
}

func TestWatchApplyLateHealthy(t *testing.T) {
	var calls atomic.Int64
	check := func() bool { return calls.Add(1) >= 3 } // healthy on the 3rd poll
	if !WatchApply(check, 400*time.Millisecond, 10*time.Millisecond, 25*time.Millisecond) {
		t.Fatal("probe that recovers inside the window must return true")
	}
}

func TestWatchApplyZeroWindowProbesOnce(t *testing.T) {
	var calls atomic.Int64
	if !WatchApply(func() bool { return calls.Add(1) > 0 }, 0, 0, 0) {
		t.Fatal("a zero window must fall back to a single probe")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("zero window must probe exactly once, got %d", got)
	}
}

func TestWatchApplySettleNeverExceedsWindow(t *testing.T) {
	// A settle longer than the window must not outlive the window itself.
	started := time.Now()
	if WatchApply(func() bool { return false }, 80*time.Millisecond, 2*time.Second, 20*time.Millisecond) {
		t.Fatal("dead probe must return false")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("watch ran %v, settle must be clamped to the window", elapsed)
	}
}
