package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/executor"
	"github.com/mobiusmesh/mobiusmesh/internal/fabric"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/models"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

type RouteMode string

const (
	RouteLocal        RouteMode = "local"
	RouteRemoteSingle RouteMode = "remote-single"
	RouteDistributed  RouteMode = "distributed-rpc"
)

type PlanNode struct {
	PeerID      string  `json:"peer_id"`
	NodeName    string  `json:"node_name"`
	Addr        string  `json:"addr"`
	Backend     string  `json:"backend"`
	AllocVRAMMB uint64  `json:"alloc_vram_mb"`
	Weight      float64 `json:"weight"`
	RTTMs       float64 `json:"rtt_ms"`
}

type ExecutionPlan struct {
	ModelID     string     `json:"model_id"`
	Mode        RouteMode  `json:"mode"`
	Disposable  bool       `json:"disposable"`
	TensorSplit string     `json:"tensor_split,omitempty"`
	Nodes       []PlanNode `json:"nodes"`
	Reason      string     `json:"reason"`
}

func BuildPlan(
	model models.ModelEntry,
	localHW telemetry.HardwareProfile,
	localGuard guard.Snapshot,
	peers []fabric.RemotePeerState,
	policy config.SplitPolicy,
	forceDistributed bool,
) (ExecutionPlan, error) {
	localCapMB := uint64(float64(localHW.TotalVRAMFreeMB()) * localGuard.VRAMCapRatio)
	localBackend := localHW.BestBackend()

	// 1. Prefer local single-node execution unless forceDistributed is requested.
	if !forceDistributed && (localGuard.State == guard.StateReady || localGuard.State == guard.StateBusy) {
		if localCapMB >= model.EstimatedVRAMMB {
			return ExecutionPlan{
				ModelID: model.ID,
				Mode:    RouteLocal,
				Nodes: []PlanNode{{
					PeerID:      localHW.NodeID,
					NodeName:    localHW.NodeName,
					Backend:     localBackend,
					AllocVRAMMB: localCapMB,
					Weight:      1,
				}},
				Reason: "fits in local capped VRAM",
			}, nil
		}
	}

	// Collect eligible READY/BUSY worker peers.
	type candidate struct {
		state   fabric.RemotePeerState
		best    fabric.LinkMetric
		capMB   uint64
		compute float64
	}
	var workers []candidate
	for _, ps := range peers {
		if !ps.Online || ps.Peer.Role != config.RoleWorker || ps.Heartbeat == nil {
			continue
		}
		if ps.Heartbeat.GuardState != string(guard.StateReady) && ps.Heartbeat.GuardState != string(guard.StateBusy) {
			continue
		}
		var link fabric.LinkMetric
		if len(ps.Links) > 0 {
			link = ps.Links[0]
		} else if len(ps.Peer.Addresses) > 0 {
			link = fabric.LinkMetric{Addr: ps.Peer.Addresses[0], Kind: "lan", RTTMs: 1.0, BandwidthMbps: 1000}
		} else {
			continue
		}
		capRatio := ps.Heartbeat.VRAMCapRatio
		if capRatio < 0.10 {
			capRatio = 0.10
		} else if capRatio > 0.95 {
			capRatio = 0.95
		}
		capMB := uint64(float64(ps.Heartbeat.VRAMFreeMB) * capRatio)
		if capMB == 0 {
			capMB = 2048
		}
		workers = append(workers, candidate{
			state:   ps,
			best:    link,
			capMB:   capMB,
			compute: backendComputeFactor(ps.Heartbeat.Backend),
		})
	}

	// 2. Request-level remote-single fallback if a single peer can hold the model.
	if !forceDistributed {
		for _, w := range workers {
			if w.capMB >= model.EstimatedVRAMMB {
				return ExecutionPlan{
					ModelID: model.ID,
					Mode:    RouteRemoteSingle,
					Nodes: []PlanNode{{
						PeerID:      w.state.Peer.PeerID,
						NodeName:    w.state.Heartbeat.NodeName,
						Addr:        w.best.Addr,
						Backend:     w.state.Heartbeat.Backend,
						AllocVRAMMB: w.capMB,
						Weight:      1,
						RTTMs:       w.best.RTTMs,
					}},
					Reason: "routed to single capable worker",
				}, nil
			}
		}
	}

	// 3. Distributed layer-split RPC pooling across low-latency eligible workers.
	var eligible []candidate
	for _, w := range workers {
		if localHW.LlamaBuildTag != "" && w.state.Heartbeat.LlamaBuildTag != "" &&
			localHW.LlamaBuildTag != w.state.Heartbeat.LlamaBuildTag {
			continue
		}
		if !policy.AllowCrossVendorSplit && !forceDistributed &&
			localBackend != "cpu" && w.state.Heartbeat.Backend != "cpu" &&
			w.state.Heartbeat.Backend != localBackend {
			continue
		}
		isLoopback := strings.HasPrefix(w.best.Addr, "127.0.0.1:")
		if isLoopback && !policy.AllowLocalLoopback {
			continue
		}
		if !isLoopback && w.best.Kind == "wan" && !policy.AllowWANSplit {
			continue
		}
		if !isLoopback && !forceDistributed && (w.best.RTTMs > policy.MaxRTTMs || w.best.BandwidthMbps < policy.MinBandwidthMbps) {
			continue
		}
		eligible = append(eligible, w)
	}

	if len(eligible) == 0 {
		// Graceful fallback to local even if tight on VRAM
		if localGuard.State == guard.StateReady || localGuard.State == guard.StateBusy {
			return ExecutionPlan{
				ModelID: model.ID,
				Mode:    RouteLocal,
				Nodes: []PlanNode{{
					PeerID:      localHW.NodeID,
					NodeName:    localHW.NodeName,
					Backend:     localBackend,
					AllocVRAMMB: localCapMB,
					Weight:      1,
				}},
				Reason: "no eligible RPC workers; falling back to local execution",
			}, nil
		}
		return ExecutionPlan{}, errors.New("no eligible local or remote workers available")
	}

	sort.Slice(eligible, func(i, j int) bool {
		return eligible[i].capMB > eligible[j].capMB
	})

	// Asymmetric tensor-split weights: llama.cpp --tensor-split lists LOCAL first, then each --rpc endpoint in order.
	localWeight := computeAsymWeight(localCapMB, backendComputeFactor(localBackend), 0)
	nodes := []PlanNode{{
		PeerID:      localHW.NodeID,
		NodeName:    localHW.NodeName,
		Backend:     localBackend,
		AllocVRAMMB: localCapMB,
		Weight:      localWeight,
	}}
	weights := []string{fmt.Sprintf("%.2f", localWeight)}

	totalPool := localCapMB
	for _, w := range eligible {
		wt := computeAsymWeight(w.capMB, w.compute, w.best.RTTMs)
		nodes = append(nodes, PlanNode{
			PeerID:      w.state.Peer.PeerID,
			NodeName:    w.state.Heartbeat.NodeName,
			Addr:        w.best.Addr,
			Backend:     w.state.Heartbeat.Backend,
			AllocVRAMMB: w.capMB,
			Weight:      wt,
			RTTMs:       w.best.RTTMs,
		})
		weights = append(weights, fmt.Sprintf("%.2f", wt))
		totalPool += w.capMB
		if !forceDistributed && totalPool >= model.EstimatedVRAMMB {
			break
		}
	}

	return ExecutionPlan{
		ModelID:     model.ID,
		Mode:        RouteDistributed,
		Disposable:  true,
		TensorSplit: strings.Join(weights, ","),
		Nodes:       nodes,
		Reason:      fmt.Sprintf("pooled %d nodes (%d MB total capped VRAM)", len(nodes), totalPool),
	}, nil
}

func backendComputeFactor(backend string) float64 {
	switch backend {
	case "cuda":
		return 1.0
	case "metal", "vulkan":
		return 0.75
	default:
		return 0.30
	}
}

func computeAsymWeight(capMB uint64, computeFactor, rttMs float64) float64 {
	if capMB < 512 {
		capMB = 512
	}
	latencyPenalty := 1.0 / (1.0 + rttMs/10.0)
	w := (float64(capMB) / 1024.0) * computeFactor * latencyPenalty
	return math.Max(0.25, math.Round(w*100)/100)
}

type ActiveDeployment struct {
	TaskID   string                 `json:"task_id"`
	Model    models.ModelEntry      `json:"model"`
	Plan     ExecutionPlan          `json:"plan"`
	Endpoint string                 `json:"endpoint"`
	tunnels  []*fabric.RPCTunnel
	remotes  []struct{ peerID, addr string }
}

type Coordinator struct {
	deployMu sync.Mutex
	mu       sync.Mutex
	active   *ActiveDeployment
	mesh     *fabric.MeshNode
	llamaSrv *executor.LlamaServer
	audit    *security.AuditLogger
}

func NewCoordinator(mesh *fabric.MeshNode, llamaSrv *executor.LlamaServer, audit *security.AuditLogger) *Coordinator {
	return &Coordinator{
		mesh:     mesh,
		llamaSrv: llamaSrv,
		audit:    audit,
	}
}

func (c *Coordinator) Current() *ActiveDeployment {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *Coordinator) Deploy(ctx context.Context, model models.ModelEntry, plan ExecutionPlan) (*ActiveDeployment, error) {
	c.deployMu.Lock()
	defer c.deployMu.Unlock()
	c.unloadLocked()

	var tidBuf [8]byte
	_, _ = rand.Read(tidBuf[:])
	taskID := "task-" + hex.EncodeToString(tidBuf[:])
	dep := &ActiveDeployment{
		TaskID: taskID,
		Model:  model,
		Plan:   plan,
	}

	var rpcEndpoints []string
	if plan.Mode == RouteDistributed && len(plan.Nodes) > 1 {
		for _, n := range plan.Nodes[1:] {
			allocResp, err := c.mesh.RequestRPCAlloc(ctx, n.PeerID, n.Addr, fabric.RPCAllocRequest{
				TaskID:   taskID,
				MaxMemMB: n.AllocVRAMMB,
			})
			if err != nil || !allocResp.OK {
				c.cleanupDeployment(dep)
				msg := "rpc_alloc failed"
				if err != nil {
					msg = err.Error()
				} else if allocResp.Error != "" {
					msg = allocResp.Error
				}
				return nil, fmt.Errorf("worker %s: %s", security.ShortID(n.PeerID), msg)
			}
			dep.remotes = append(dep.remotes, struct{ peerID, addr string }{n.PeerID, n.Addr})

			tun, err := c.mesh.OpenRPCTunnel(n.PeerID, n.Addr, allocResp.Port)
			if err != nil {
				c.cleanupDeployment(dep)
				return nil, err
			}
			dep.tunnels = append(dep.tunnels, tun)
			rpcEndpoints = append(rpcEndpoints, tun.LocalAddr)
		}
	}

	inst, err := c.llamaSrv.StartServer(ctx, taskID, executor.LlamaServerPayload{
		ModelPath:    model.Path,
		RPCEndpoints: rpcEndpoints,
		TensorSplit:  plan.TensorSplit,
		CtxSize:      4096,
		NGPULayers:   99,
	})
	if err != nil {
		c.cleanupDeployment(dep)
		return nil, err
	}
	dep.Endpoint = inst.BaseURL

	c.mu.Lock()
	c.active = dep
	c.mu.Unlock()

	c.audit.Log(security.AuditEvent{
		Event:     "model_deployed",
		Transport: string(plan.Mode),
		ModelHash: model.SHA256,
	})
	return dep, nil
}

func (c *Coordinator) Unload() {
	c.deployMu.Lock()
	defer c.deployMu.Unlock()
	c.unloadLocked()
}

func (c *Coordinator) unloadLocked() {
	c.mu.Lock()
	dep := c.active
	c.active = nil
	c.mu.Unlock()
	if dep != nil {
		c.cleanupDeployment(dep)
	}
}

func (c *Coordinator) cleanupDeployment(dep *ActiveDeployment) {
	_ = c.llamaSrv.Kill(dep.TaskID)
	for _, t := range dep.tunnels {
		t.Close()
	}
	for _, r := range dep.remotes {
		c.mesh.RequestRPCRelease(context.Background(), r.peerID, r.addr, dep.TaskID)
	}
}
