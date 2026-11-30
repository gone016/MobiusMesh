package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/runtime"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

type LlamaServerPayload struct {
	ModelPath   string   `json:"model_path"`
	RPCEndpoints []string `json:"rpc_endpoints,omitempty"`
	TensorSplit string   `json:"tensor_split,omitempty"`
	CtxSize     int      `json:"ctx_size,omitempty"`
	NGPULayers  int      `json:"ngl,omitempty"`
}

type ServerInstance struct {
	TaskID    string
	ModelPath string
	BaseURL   string
	Port      int
	cmd       *exec.Cmd
	pid       int
	logs      *security.RingBuffer
	done      chan struct{}
}

type LlamaServer struct {
	mu        sync.Mutex
	dataDir   string
	rtMgr     *runtime.Manager
	isolator  *security.ProcessIsolator
	instances map[string]*ServerInstance
}

func NewLlamaServer(dataDir string, rtMgr *runtime.Manager, isolator *security.ProcessIsolator) *LlamaServer {
	return &LlamaServer{
		dataDir:   dataDir,
		rtMgr:     rtMgr,
		isolator:  isolator,
		instances: make(map[string]*ServerInstance),
	}
}

func (s *LlamaServer) Kind() string        { return "llama-infer" }
func (s *LlamaServer) Description() string { return "Isolated 127.0.0.1 llama-server inference engine" }
func (s *LlamaServer) Capabilities(hw telemetry.HardwareProfile) []string {
	return []string{"openai-compat", "layer-split", hw.BestBackend()}
}

func (s *LlamaServer) Prepare(ctx context.Context, spec TaskSpec) error {
	st := s.rtMgr.Status()
	if !st.Installed || !st.Verified {
		return errors.New("llama.cpp runtime not installed or integrity failed")
	}
	return s.rtMgr.VerifyBeforeSpawn(st.LlamaServerBin)
}

func (s *LlamaServer) StartServer(ctx context.Context, taskID string, p LlamaServerPayload) (*ServerInstance, error) {
	st := s.rtMgr.Status()
	if !st.Installed || !st.Verified {
		return nil, errors.New("runtime not installed")
	}
	if err := s.rtMgr.VerifyBeforeSpawn(st.LlamaServerBin); err != nil {
		return nil, err
	}
	port, err := pickFreeLoopbackPort()
	if err != nil {
		return nil, err
	}
	sandboxDir, err := security.SafeJoin(filepath.Join(s.dataDir, "sandboxes"), "srv-"+taskID)
	if err != nil {
		return nil, err
	}
	_ = os.MkdirAll(sandboxDir, 0o700)

	ngl := p.NGPULayers
	if ngl <= 0 {
		ngl = 99
	}
	ctxSize := p.CtxSize
	if ctxSize <= 0 {
		ctxSize = 4096
	}
	args := []string{
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"-m", p.ModelPath,
		"-ngl", strconv.Itoa(ngl),
		"-c", strconv.Itoa(ctxSize),
	}
	if len(p.RPCEndpoints) > 0 {
		args = append(args, "--rpc", strings.Join(p.RPCEndpoints, ","), "--split-mode", "layer")
		if p.TensorSplit != "" {
			args = append(args, "--tensor-split", p.TensorSplit)
		}
	}

	cmd := exec.Command(st.LlamaServerBin, args...)
	cmd.Dir = sandboxDir
	cmd.Env = security.SanitizedEnv(runtime.RuntimeLibEnv(st.LlamaServerBin)...)
	logs := security.NewRingBuffer(64 * 1024)
	cmd.Stdout = logs
	cmd.Stderr = logs
	s.isolator.PrepareCmd(cmd)

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := s.isolator.Attach(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}

	inst := &ServerInstance{
		TaskID:    taskID,
		ModelPath: p.ModelPath,
		BaseURL:   fmt.Sprintf("http://127.0.0.1:%d", port),
		Port:      port,
		cmd:       cmd,
		pid:       cmd.Process.Pid,
		logs:      logs,
		done:      make(chan struct{}),
	}
	s.mu.Lock()
	s.instances[taskID] = inst
	s.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		s.mu.Lock()
		if cur, ok := s.instances[taskID]; ok && cur == inst {
			delete(s.instances, taskID)
		}
		s.mu.Unlock()
		s.isolator.Release(inst.pid)
		close(inst.done)
	}()

	// Poll /health until ready (up to 60s for larger models)
	client := &http.Client{Timeout: 1 * time.Second}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			_ = s.Kill(taskID)
			return nil, ctx.Err()
		case <-inst.done:
			return nil, fmt.Errorf("llama-server exited early: %s", logs.String())
		default:
		}
		resp, err := client.Get(inst.BaseURL + "/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return inst, nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	_ = s.Kill(taskID)
	return nil, errors.New("llama-server health timeout")
}

func (s *LlamaServer) Run(ctx context.Context, spec TaskSpec, events chan<- TaskEvent) error {
	var p LlamaServerPayload
	if err := json.Unmarshal(spec.Payload, &p); err != nil {
		return err
	}
	inst, err := s.StartServer(ctx, spec.ID, p)
	if err != nil {
		return err
	}
	if events != nil {
		events <- TaskEvent{TaskID: spec.ID, Status: "running", Message: inst.BaseURL}
	}
	return nil
}

func (s *LlamaServer) Drain(ctx context.Context, taskID string, grace time.Duration) error {
	return s.Kill(taskID)
}

func (s *LlamaServer) Kill(taskID string) error {
	s.mu.Lock()
	inst, ok := s.instances[taskID]
	if ok {
		delete(s.instances, taskID)
	}
	s.mu.Unlock()
	if ok && inst != nil {
		s.isolator.Kill(inst.pid)
	}
	return nil
}

func (s *LlamaServer) Cleanup(taskID string) error {
	_ = s.Kill(taskID)
	sandboxDir, err := security.SafeJoin(filepath.Join(s.dataDir, "sandboxes"), "srv-"+taskID)
	if err == nil {
		_ = os.RemoveAll(sandboxDir)
	}
	return nil
}

func (s *LlamaServer) KillAll() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.instances))
	for id := range s.instances {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		_ = s.Kill(id)
	}
}
