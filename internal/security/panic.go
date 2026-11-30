package security

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
)

type PanicState struct {
	Panicked  bool   `json:"panicked"`
	Reason    string `json:"reason,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

type PanicController struct {
	active  atomic.Bool
	mu      sync.Mutex
	lockDir string
	audit   *AuditLogger
	closers []func()
	secrets [][]byte
}

func NewPanicController(dataDir string, audit *AuditLogger) *PanicController {
	pc := &PanicController{
		lockDir: dataDir,
		audit:   audit,
	}
	if st := pc.Status(); st.Panicked {
		pc.active.Store(true)
	}
	return pc
}

func (pc *PanicController) lockPath() string {
	return filepath.Join(pc.lockDir, "panic.lock")
}

func (pc *PanicController) IsActive() bool {
	return pc.active.Load()
}

func (pc *PanicController) RegisterCloser(fn func()) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.closers = append(pc.closers, fn)
}

func (pc *PanicController) RegisterSecret(buf []byte) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.secrets = append(pc.secrets, buf)
}

func (pc *PanicController) Status() PanicState {
	raw, err := os.ReadFile(pc.lockPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PanicState{Panicked: false}
		}
		return PanicState{Panicked: true, Reason: "unreadable panic.lock"}
	}
	var st PanicState
	if json.Unmarshal(raw, &st) != nil {
		return PanicState{Panicked: true, Reason: "corrupt panic.lock"}
	}
	st.Panicked = true
	return st
}

// Trigger executes the irreversible emergency isolation sequence:
// 1) flip atomic flag, 2) close all listeners/tunnels/subprocesses, 3) zero volatile secrets, 4) persist panic.lock, 5) audit.
func (pc *PanicController) Trigger(reason string) error {
	if reason == "" {
		reason = "manual_panic"
	}
	pc.active.Store(true)

	pc.mu.Lock()
	closers := append([]func(){}, pc.closers...)
	secrets := append([][]byte(nil), pc.secrets...)
	pc.secrets = nil

	for _, fn := range closers {
		if fn != nil {
			fn()
		}
	}
	for _, s := range secrets {
		ZeroBytes(s)
	}

	st := PanicState{
		Panicked:  true,
		Reason:    reason,
		Timestamp: config.NowUTC(),
	}
	err := config.WriteAtomicJSON(pc.lockPath(), st, 0o600)
	pc.mu.Unlock()
	if err != nil {
		return err
	}
	pc.audit.Log(AuditEvent{
		Event: "panic_triggered",
		Err:   reason,
	})
	return nil
}

func (pc *PanicController) Unpanic() error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if err := os.Remove(pc.lockPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pc.active.Store(false)
	pc.audit.Log(AuditEvent{
		Event: "panic_cleared",
	})
	return nil
}
