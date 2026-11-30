package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

type ResourceReq struct {
	VRAMMB uint64 `json:"vram_mb"`
}

type TaskSpec struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"` // "llama-infer" | "llama-rpc-worker" | "exec-probe"
	Requirements ResourceReq     `json:"requirements"`
	Payload      json.RawMessage `json:"payload"`
	Disposable   bool            `json:"disposable"`
}

type TaskEvent struct {
	TaskID  string `json:"task_id"`
	Status  string `json:"status"` // "preparing" | "running" | "drained" | "killed" | "failed"
	Message string `json:"message,omitempty"`
}

type PluginInfo struct {
	Kind         string   `json:"kind"`
	Description  string   `json:"description"`
	Capabilities []string `json:"capabilities"`
	SafeBuiltin  bool     `json:"safe_builtin"`
}

type Executor interface {
	Kind() string
	Description() string
	Capabilities(hw telemetry.HardwareProfile) []string
	Prepare(ctx context.Context, spec TaskSpec) error
	Run(ctx context.Context, spec TaskSpec, events chan<- TaskEvent) error
	Drain(ctx context.Context, taskID string, grace time.Duration) error
	Kill(taskID string) error
	Cleanup(taskID string) error
}

type Registry struct {
	mu    sync.RWMutex
	items map[string]Executor
}

func NewRegistry() *Registry {
	return &Registry{items: make(map[string]Executor)}
}

func (r *Registry) Register(ex Executor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items[ex.Kind()] = ex
}

func (r *Registry) Get(kind string) (Executor, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ex, ok := r.items[kind]
	if !ok {
		return nil, fmt.Errorf("executor %q not registered", kind)
	}
	return ex, nil
}

func (r *Registry) List(hw telemetry.HardwareProfile) []PluginInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PluginInfo, 0, len(r.items))
	for _, ex := range r.items {
		out = append(out, PluginInfo{
			Kind:         ex.Kind(),
			Description:  ex.Description(),
			Capabilities: ex.Capabilities(hw),
			SafeBuiltin:  true,
		})
	}
	return out
}
