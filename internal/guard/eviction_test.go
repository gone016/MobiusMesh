package guard

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

func TestGuardBusyToEvictedIntegration(t *testing.T) {
	sm := NewStateMachine(config.GuardBalanced, 0.70, 1)
	sm.grace = 40 * time.Millisecond

	var evictedCount atomic.Int32
	var lastReason atomic.Value
	sm.OnEvict(func(reason string) {
		evictedCount.Add(1)
		lastReason.Store(reason)
	})

	hw := telemetry.HardwareProfile{
		OnACPower:  true,
		HasBattery: true,
		GPUs:       []telemetry.GPUInfo{{TempC: 60}},
	}
	if s := sm.Evaluate(hw); s.State != StateReady {
		t.Fatalf("expected READY, got %s", s.State)
	}
	if !sm.AcquireBusy() {
		t.Fatal("AcquireBusy failed")
	}

	// Simulate sudden battery unplug -> DRAINING -> EVICTED
	onAC := false
	sm.SetOverride(&SimOverride{ForceOnAC: &onAC})
	if s := sm.Evaluate(hw); s.State != StateDraining {
		t.Fatalf("expected DRAINING on battery, got %s", s.State)
	}
	time.Sleep(60 * time.Millisecond)
	if s := sm.Evaluate(hw); s.State != StateEvicted {
		t.Fatalf("expected EVICTED after grace, got %s", s.State)
	}
	if evictedCount.Load() != 1 || lastReason.Load() != "on_battery" {
		t.Fatalf("unexpected evict callback: count=%d reason=%v", evictedCount.Load(), lastReason.Load())
	}

	// Immediate thermal critical (>=90C) bypasses DRAINING -> immediate EVICTED
	sm.SetOverride(nil)
	if s := sm.Evaluate(hw); s.State != StateReady {
		t.Fatalf("expected READY recovery, got %s", s.State)
	}
	hot := 92.0
	sm.SetOverride(&SimOverride{ForceTempC: &hot})
	if s := sm.Evaluate(hw); s.State != StateEvicted {
		t.Fatalf("expected immediate EVICTED at 92C, got %s", s.State)
	}
	if evictedCount.Load() != 2 || lastReason.Load() != "thermal_critical" {
		t.Fatalf("unexpected thermal evict: count=%d reason=%v", evictedCount.Load(), lastReason.Load())
	}
}
