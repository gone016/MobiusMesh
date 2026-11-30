package scheduler

import (
	"testing"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/fabric"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/models"
	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

func TestBuildPlanAsymmetricSplit(t *testing.T) {
	model := models.ModelEntry{
		ID:              "qwen-32b",
		EstimatedVRAMMB: 20000,
	}
	localHW := telemetry.HardwareProfile{
		NodeID:        "local",
		NodeName:      "laptop-4060",
		LlamaBuildTag: "b12823",
		GPUs:          []telemetry.GPUInfo{{Backend: "cuda", VRAMFreeMB: 8000}},
	}
	localGuard := guard.Snapshot{State: guard.StateReady, VRAMCapRatio: 0.75}
	peers := []fabric.RemotePeerState{{
		Peer:   config.TrustedPeer{PeerID: "am_worker1", Role: config.RoleWorker},
		Online: true,
		Heartbeat: &fabric.HeartbeatPayload{
			NodeName:      "desktop-4090",
			GuardState:    string(guard.StateReady),
			VRAMCapRatio:  0.80,
			LlamaBuildTag: "b12823",
			Backend:       "cuda",
			VRAMFreeMB:    24000,
		},
		Links: []fabric.LinkMetric{{Addr: "192.168.1.50:9000", Kind: "lan", RTTMs: 0.8, BandwidthMbps: 2500}},
	}}

	plan, err := BuildPlan(model, localHW, localGuard, peers, config.DefaultConfig().SplitPolicy, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mode != RouteDistributed || !plan.Disposable || len(plan.Nodes) != 2 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if plan.Nodes[1].Weight <= plan.Nodes[0].Weight {
		t.Fatalf("expected 4090 weight > 4060 weight, got %v vs %v", plan.Nodes[1].Weight, plan.Nodes[0].Weight)
	}
}
