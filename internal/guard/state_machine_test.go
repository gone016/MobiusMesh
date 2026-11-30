package guard

import (
	"testing"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

func TestGuardStateTransitions(t *testing.T) {
	sm := NewStateMachine(config.GuardBalanced, 0.70, 1)
	sm.grace = 50 * time.Millisecond

	evicted := ""
	sm.OnEvict(func(reason string) {
		evicted = reason
	})

	hw := telemetry.HardwareProfile{
		OnACPower:  true,
		HasBattery: true,
		GPUs:       []telemetry.GPUInfo{{TempC: 55}},
	}
	if s := sm.Evaluate(hw); s.State != StateReady {
		t.Fatalf("expected READY, got %s", s.State)
	}
	if !sm.AcquireBusy() {
		t.Fatal("expected AcquireBusy true")
	}

	// Trigger fullscreen -> DRAINING -> EVICTED after grace
	fs := true
	sm.SetOverride(&SimOverride{ForceFullscreen: &fs})
	if s := sm.Evaluate(hw); s.State != StateDraining {
		t.Fatalf("expected DRAINING, got %s", s.State)
	}
	time.Sleep(70 * time.Millisecond)
	if s := sm.Evaluate(hw); s.State != StateEvicted || evicted != "fullscreen_app" {
		t.Fatalf("expected EVICTED(fullscreen_app), got %s (%s)", s.State, evicted)
	}

	// Clear override -> recover to READY
	sm.SetOverride(nil)
	if s := sm.Evaluate(hw); s.State != StateReady {
		t.Fatalf("expected recovery to READY, got %s", s.State)
	}
}
