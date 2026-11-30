package fabric

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

func TestWANRelayEndToEnd(t *testing.T) {
	rs, err := NewRelayServer()
	if err != nil {
		t.Fatal(err)
	}
	relayAddr, err := rs.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()

	makeNode := func(onInfer func(context.Context, []byte) (int, []byte, error)) (*MeshNode, *security.PairingManager, *security.Identity, *security.PanicController) {
		dir := t.TempDir()
		trust, _ := security.LoadTrustStore(dir)
		rev, _ := security.LoadRevocationStore(dir)
		id, err := security.LoadOrCreateIdentity(dir, trust, rev)
		if err != nil {
			t.Fatal(err)
		}
		audit := security.NewAuditLogger(dir)
		pm := security.NewPairingManager()
		pt := security.NewPenaltyTracker(rev)
		pc := security.NewPanicController(dir, audit)
		sm := guard.NewStateMachine(config.GuardBalanced, 0.70, 5)
		mn := NewMeshNode(MeshDeps{
			Identity:   id,
			Trust:      trust,
			Revoked:    rev,
			Pairing:    pm,
			Penalty:    pt,
			Audit:      audit,
			PanicCtrl:  pc,
			GuardSM:    sm,
			OnWANInfer: onInfer,
		})
		return mn, pm, id, pc
	}

	nodeA, _, idA, _ := makeNode(nil)
	nodeB, pmB, idB, panicB := makeNode(func(_ context.Context, raw []byte) (int, []byte, error) {
		return 200, []byte(`{"id":"wan-ok","echo_len":` + string(rune('0'+len(raw)%10)) + `}`), nil
	})
	defer nodeA.Close()
	defer nodeB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	nodeB.ConnectRelay(ctx, relayAddr)

	// Wait for nodeB to register on relay
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rs.Stats().RegisteredPeers >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rs.Stats().RegisteredPeers < 1 {
		t.Fatalf("nodeB did not register on relay in time")
	}

	code, _, err := pmB.GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	nodeB.SetAcceptWorkerPairing(true)

	relayTarget := FormatRelayAddr(relayAddr, idB.PeerID())
	tp, err := nodeA.PairWithPeer(ctx, relayTarget, code, "wan-worker", config.RoleWorker)
	if err != nil {
		t.Fatalf("PairWithPeer via relay failed: %v", err)
	}
	if tp.PeerID != idB.PeerID() {
		t.Fatalf("expected peer %s, got %s", idB.PeerID(), tp.PeerID)
	}

	// Heartbeat over Relay
	if err := nodeA.SendHeartbeat(ctx, idB.PeerID(), relayTarget, HeartbeatPayload{
		NodeName: "nodeA",
	}); err != nil {
		t.Fatalf("SendHeartbeat via relay failed: %v", err)
	}

	// Request-level WAN inference over Relay (end-to-end mTLS 1.3 inside Relay circuit)
	status, body, err := nodeA.SendWANInfer(ctx, idB.PeerID(), relayTarget, []byte(`{"model":"auto","messages":[]}`))
	if err != nil {
		t.Fatalf("SendWANInfer failed: %v", err)
	}
	if status != 200 || !strings.Contains(string(body), "wan-ok") {
		t.Fatalf("unexpected WAN inference result: status=%d body=%s", status, string(body))
	}

	// Revocation must reject at inner mTLS even when Relay circuit succeeds
	if err := nodeB.RevokePeer(idA.PeerID(), "wan-revoke-test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := nodeA.SendWANInfer(ctx, idB.PeerID(), relayTarget, []byte(`{"model":"auto"}`)); err == nil {
		t.Fatalf("expected revoked peer to fail WAN inference")
	}

	// Panic switch on nodeB must disconnect relay registration
	if err := panicB.Trigger("wan-panic-test"); err != nil {
		t.Fatal(err)
	}
	nodeB.Close()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rs.Stats().RegisteredPeers == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rs.Stats().RegisteredPeers != 0 {
		t.Fatalf("expected relay peers=0 after panic/close, got %d", rs.Stats().RegisteredPeers)
	}
}
