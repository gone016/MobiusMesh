//go:build !windows

package security

import (
	"os/exec"
	"sync"
	"syscall"
)

type ProcessIsolator struct {
	mu    sync.Mutex
	pgids map[int]struct{}
}

func NewProcessIsolator() *ProcessIsolator {
	return &ProcessIsolator{pgids: make(map[int]struct{})}
}

func (pi *ProcessIsolator) PrepareCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func (pi *ProcessIsolator) Attach(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	pi.mu.Lock()
	pi.pgids[cmd.Process.Pid] = struct{}{}
	pi.mu.Unlock()
	return nil
}

func (pi *ProcessIsolator) Kill(pid int) {
	pi.mu.Lock()
	delete(pi.pgids, pid)
	pi.mu.Unlock()
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

func (pi *ProcessIsolator) Release(pid int) {
	pi.mu.Lock()
	delete(pi.pgids, pid)
	pi.mu.Unlock()
}

func (pi *ProcessIsolator) KillAll() {
	pi.mu.Lock()
	pids := make([]int, 0, len(pi.pgids))
	for pid := range pi.pgids {
		pids = append(pids, pid)
	}
	pi.pgids = make(map[int]struct{})
	pi.mu.Unlock()
	for _, pid := range pids {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
