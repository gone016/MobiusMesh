//go:build windows

package security

import (
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type ProcessIsolator struct {
	mu   sync.Mutex
	jobs map[int]windows.Handle
}

func NewProcessIsolator() *ProcessIsolator {
	return &ProcessIsolator{jobs: make(map[int]windows.Handle)}
}

func (pi *ProcessIsolator) PrepareCmd(cmd *exec.Cmd) {
	// Hide console windows for background engine subprocesses on Windows.
	cmd.SysProcAttr = &windows.SysProcAttr{
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
	}
}

func (pi *ProcessIsolator) Attach(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("create job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("set job object limits: %w", err)
	}
	procHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("open process %d: %w", cmd.Process.Pid, err)
	}
	defer windows.CloseHandle(procHandle)

	if err := windows.AssignProcessToJobObject(job, procHandle); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("assign process to job: %w", err)
	}

	pi.mu.Lock()
	pi.jobs[cmd.Process.Pid] = job
	pi.mu.Unlock()
	return nil
}

func (pi *ProcessIsolator) Kill(pid int) {
	pi.mu.Lock()
	job, ok := pi.jobs[pid]
	if ok {
		delete(pi.jobs, pid)
	}
	pi.mu.Unlock()
	if ok && job != 0 {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
	}
}

func (pi *ProcessIsolator) Release(pid int) {
	pi.mu.Lock()
	job, ok := pi.jobs[pid]
	if ok {
		delete(pi.jobs, pid)
	}
	pi.mu.Unlock()
	if ok && job != 0 {
		_ = windows.CloseHandle(job)
	}
}

func (pi *ProcessIsolator) KillAll() {
	pi.mu.Lock()
	jobs := pi.jobs
	pi.jobs = make(map[int]windows.Handle)
	pi.mu.Unlock()
	for _, job := range jobs {
		if job != 0 {
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
		}
	}
}
