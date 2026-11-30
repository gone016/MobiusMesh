package guard

import (
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

type State string

const (
	StateReady    State = "READY"
	StateBusy     State = "BUSY"
	StateDraining State = "DRAINING"
	StateEvicted  State = "EVICTED"
	StateOffline  State = "OFFLINE"
)

type SimOverride struct {
	ForceFullscreen *bool    `json:"force_fullscreen,omitempty"`
	ForceOnAC       *bool    `json:"force_on_ac,omitempty"`
	ForceTempC      *float64 `json:"force_temp_c,omitempty"`
	ForceIdleSec    *uint64  `json:"force_idle_sec,omitempty"`
}

type Snapshot struct {
	State       State            `json:"state"`
	Mode        config.GuardMode `json:"mode"`
	Reason      string           `json:"reason,omitempty"`
	VRAMCapRatio float64         `json:"vram_cap_ratio"`
	DrainingAt  string           `json:"draining_at,omitempty"`
	UpdatedAt   string           `json:"updated_at"`
}

type StateMachine struct {
	mu           sync.Mutex
	state        State
	mode         config.GuardMode
	vramCapRatio float64
	grace        time.Duration
	reason       string
	drainingAt   time.Time
	manualPause  bool
	busyCount    int
	override     *SimOverride
	onEvict      []func(reason string)
}

func NewStateMachine(mode config.GuardMode, vramCapRatio float64, graceSec int) *StateMachine {
	if graceSec < 3 {
		graceSec = 10
	}
	return &StateMachine{
		state:        StateReady,
		mode:         mode,
		vramCapRatio: vramCapRatio,
		grace:        time.Duration(graceSec) * time.Second,
	}
}

func (sm *StateMachine) OnEvict(fn func(reason string)) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.onEvict = append(sm.onEvict, fn)
}

func (sm *StateMachine) SetMode(mode config.GuardMode, vramCapRatio float64) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.mode = mode
	if vramCapRatio >= 0.1 && vramCapRatio <= 0.95 {
		sm.vramCapRatio = vramCapRatio
	}
}

func (sm *StateMachine) SetManualPause(paused bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.manualPause = paused
	if paused {
		sm.state = StateOffline
		sm.reason = "manual_pause"
	} else if sm.state == StateOffline {
		sm.state = StateReady
		sm.reason = ""
	}
}

func (sm *StateMachine) SetOverride(ov *SimOverride) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.override = ov
}

func (sm *StateMachine) AcquireBusy() bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.state != StateReady && sm.state != StateBusy {
		return false
	}
	sm.busyCount++
	sm.state = StateBusy
	return true
}

func (sm *StateMachine) ReleaseBusy() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.busyCount > 0 {
		sm.busyCount--
	}
	if sm.busyCount == 0 && sm.state == StateBusy {
		sm.state = StateReady
		sm.reason = ""
	}
}

func (sm *StateMachine) Snapshot() Snapshot {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	capRatio := sm.effectiveCapLocked()
	snap := Snapshot{
		State:        sm.state,
		Mode:         sm.mode,
		Reason:       sm.reason,
		VRAMCapRatio: capRatio,
		UpdatedAt:    config.NowUTC(),
	}
	if !sm.drainingAt.IsZero() {
		snap.DrainingAt = sm.drainingAt.UTC().Format(time.RFC3339)
	}
	return snap
}

func (sm *StateMachine) effectiveCapLocked() float64 {
	if sm.mode == config.GuardFull && sm.vramCapRatio < 0.90 {
		return 0.90
	}
	return sm.vramCapRatio
}

// Evaluate applies hardware telemetry + SimOverride and drives READY/BUSY/DRAINING/EVICTED transitions.
func (sm *StateMachine) Evaluate(hw telemetry.HardwareProfile) Snapshot {
	sm.mu.Lock()
	if sm.manualPause {
		sm.state = StateOffline
		sm.reason = "manual_pause"
		sm.mu.Unlock()
		return sm.Snapshot()
	}

	fullscreen := hw.Fullscreen3D
	onAC := hw.OnACPower
	tempC := hw.MaxTempC()
	idleSec := hw.UserIdleSec
	if sm.override != nil {
		if sm.override.ForceFullscreen != nil {
			fullscreen = *sm.override.ForceFullscreen
		}
		if sm.override.ForceOnAC != nil {
			onAC = *sm.override.ForceOnAC
		}
		if sm.override.ForceTempC != nil {
			tempC = *sm.override.ForceTempC
		}
		if sm.override.ForceIdleSec != nil {
			idleSec = *sm.override.ForceIdleSec
		}
	}

	// Determine immediate hard-evict or drain trigger.
	hardReason := ""
	drainReason := ""

	if tempC >= 90.0 {
		hardReason = "thermal_critical"
	} else if sm.mode != config.GuardFull {
		if tempC >= 85.0 {
			drainReason = "thermal_high"
		} else if fullscreen {
			drainReason = "fullscreen_app"
		} else if hw.HasBattery && !onAC {
			drainReason = "on_battery"
		} else if sm.mode == config.GuardIdleOnly && idleSec < 180 {
			drainReason = "user_active"
		}
	}

	var evictCallbacks []func(string)
	var evictReason string

	if hardReason != "" {
		if sm.state != StateEvicted {
			sm.state = StateEvicted
			sm.reason = hardReason
			sm.drainingAt = time.Time{}
			sm.busyCount = 0
			evictCallbacks = append([]func(string){}, sm.onEvict...)
			evictReason = hardReason
		}
	} else if drainReason != "" {
		switch sm.state {
		case StateReady, StateBusy:
			sm.state = StateDraining
			sm.reason = drainReason
			sm.drainingAt = time.Now().UTC()
		case StateDraining:
			sm.reason = drainReason
			if time.Since(sm.drainingAt) >= sm.grace {
				sm.state = StateEvicted
				sm.drainingAt = time.Time{}
				sm.busyCount = 0
				evictCallbacks = append([]func(string){}, sm.onEvict...)
				evictReason = drainReason
			}
		}
	} else {
		// Recovery conditions
		switch sm.state {
		case StateDraining:
			if tempC < 75.0 {
				if sm.busyCount > 0 {
					sm.state = StateBusy
				} else {
					sm.state = StateReady
				}
				sm.reason = ""
				sm.drainingAt = time.Time{}
			}
		case StateEvicted:
			if tempC < 75.0 {
				sm.state = StateReady
				sm.reason = ""
			}
		case StateOffline:
			sm.state = StateReady
			sm.reason = ""
		}
	}
	sm.mu.Unlock()

	for _, fn := range evictCallbacks {
		if fn != nil {
			fn(evictReason)
		}
	}
	return sm.Snapshot()
}
