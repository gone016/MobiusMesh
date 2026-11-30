package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/runtime"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

type RPCWorkerPayload struct {
	TaskID   string `json:"task_id"`
	MaxMemMB uint64 `json:"max_mem_mb"`
}

type rpcInstance struct {
	taskID string
	port   int
	cmd    *exec.Cmd
	pid    int
	logs   *security.RingBuffer
	done   chan struct{}
}

type LlamaRPCWorker struct {
	mu        sync.Mutex
	dataDir   string
	rtMgr     *runtime.Manager
	isolator  *security.ProcessIsolator
	instances map[string]*rpcInstance
}

func NewLlamaRPCWorker(dataDir string, rtMgr *runtime.Manager, isolator *security.ProcessIsolator) *LlamaRPCWorker {
	return &LlamaRPCWorker{
		dataDir:   dataDir,
		rtMgr:     rtMgr,
		isolator:  isolator,
		instances: make(map[string]*rpcInstance),
	}
}

func (w *LlamaRPCWorker) Kind() string        { return "llama-rpc-worker" }
func (w *LlamaRPCWorker) Description() string { return "Isolated 127.0.0.1 llama.cpp RPC VRAM/compute worker" }
func (w *LlamaRPCWorker) Capabilities(hw telemetry.HardwareProfile) []string {
	return []string{"ggml-rpc", hw.BestBackend()}
}

func (w *LlamaRPCWorker) Prepare(ctx context.Context, spec TaskSpec) error {
	st := w.rtMgr.Status()
	if !st.Installed || !st.Verified {
		return errors.New("llama.cpp runtime not installed or integrity failed")
	}
	return w.rtMgr.VerifyBeforeSpawn(st.RPCServerBin)
}

func (w *LlamaRPCWorker) StartWorker(taskID string, maxMemMB uint64) (int, error) {
	st := w.rtMgr.Status()
	if !st.Installed || !st.Verified {
		return 0, errors.New("runtime not ready")
	}
	if err := w.rtMgr.VerifyBeforeSpawn(st.RPCServerBin); err != nil {
		return 0, err
	}
	port, err := pickFreeLoopbackPort()
	if err != nil {
		return 0, err
	}
	sandboxDir, err := security.SafeJoin(filepath.Join(w.dataDir, "sandboxes"), "rpc-"+taskID)
	if err != nil {
		return 0, err
	}
	_ = os.MkdirAll(sandboxDir, 0o700)

	args := []string{
		"-H", "127.0.0.1",
		"-p", strconv.Itoa(port),
		"-c",
	}

	cmd := exec.Command(st.RPCServerBin, args...)
	cmd.Dir = sandboxDir
	cmd.Env = security.SanitizedEnv(runtime.RuntimeLibEnv(st.RPCServerBin)...)
	logs := security.NewRingBuffer(64 * 1024)
	cmd.Stdout = logs
	cmd.Stderr = logs
	w.isolator.PrepareCmd(cmd)

	if err := cmd.Start(); err != nil {
		return 0, err
	}
	if err := w.isolator.Attach(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, err
	}

	inst := &rpcInstance{
		taskID: taskID,
		port:   port,
		cmd:    cmd,
		pid:    cmd.Process.Pid,
		logs:   logs,
		done:   make(chan struct{}),
	}
	w.mu.Lock()
	w.instances[taskID] = inst
	w.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		w.mu.Lock()
		if cur, ok := w.instances[taskID]; ok && cur == inst {
			delete(w.instances, taskID)
		}
		w.mu.Unlock()
		w.isolator.Release(inst.pid)
		close(inst.done)
	}()

	// Wait briefly for 127.0.0.1:port to accept TCP
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-inst.done:
			return 0, fmt.Errorf("rpc-server exited early: %s", logs.String())
		default:
		}
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return port, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = w.Kill(taskID)
	return 0, errors.New("rpc-server failed to bind loopback port in time")
}

func (w *LlamaRPCWorker) Run(ctx context.Context, spec TaskSpec, events chan<- TaskEvent) error {
	var p RPCWorkerPayload
	if err := json.Unmarshal(spec.Payload, &p); err != nil {
		return err
	}
	port, err := w.StartWorker(spec.ID, p.MaxMemMB)
	if err != nil {
		return err
	}
	if events != nil {
		events <- TaskEvent{TaskID: spec.ID, Status: "running", Message: fmt.Sprintf("127.0.0.1:%d", port)}
	}
	return nil
}

func (w *LlamaRPCWorker) Drain(ctx context.Context, taskID string, grace time.Duration) error {
	return w.Kill(taskID)
}

func (w *LlamaRPCWorker) Kill(taskID string) error {
	w.mu.Lock()
	inst, ok := w.instances[taskID]
	if ok {
		delete(w.instances, taskID)
	}
	w.mu.Unlock()
	if ok && inst != nil {
		w.isolator.Kill(inst.pid)
	}
	return nil
}

func (w *LlamaRPCWorker) Cleanup(taskID string) error {
	_ = w.Kill(taskID)
	sandboxDir, err := security.SafeJoin(filepath.Join(w.dataDir, "sandboxes"), "rpc-"+taskID)
	if err == nil {
		_ = os.RemoveAll(sandboxDir)
	}
	return nil
}

func (w *LlamaRPCWorker) KillAll() {
	w.mu.Lock()
	ids := make([]string, 0, len(w.instances))
	for id := range w.instances {
		ids = append(ids, id)
	}
	w.mu.Unlock()
	for _, id := range ids {
		_ = w.Kill(id)
	}
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
