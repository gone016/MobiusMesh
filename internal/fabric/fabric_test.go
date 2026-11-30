package fabric

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

func TestPairingTunnelAndInstantRevocation(t *testing.T) {
	// Start a mock loopback echo server pretending to be rpc-server on B
	rpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rpcLn.Close()
	go func() {
		for {
			c, err := rpcLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				if sc.Scan() {
					_, _ = fmt.Fprintln(c, "echo:"+sc.Text())
				}
			}(c)
		}
	}()
	rpcPort := rpcLn.Addr().(*net.TCPAddr).Port

	// Unallocated loopback listener (must be rejected by SSRF guard!)
	unallocLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer unallocLn.Close()
	unallocPort := unallocLn.Addr().(*net.TCPAddr).Port

	setup := func(onAlloc func(RPCAllocRequest) RPCAllocResponse) (*MeshNode, *security.PairingManager, *security.TrustStore, *security.Identity) {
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
			OnRPCAlloc: onAlloc,
		})
		return mn, pm, trust, id
	}

	nodeA, _, trustA, idA := setup(nil)
	nodeB, pmB, _, idB := setup(func(req RPCAllocRequest) RPCAllocResponse {
		return RPCAllocResponse{OK: true, Port: rpcPort}
	})

	if err := nodeA.Start("127.0.0.1:0", config.SecurityStealth); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeB.Start("127.0.0.1:0", config.SecurityStealth); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	// Stealth mode must keep discovery disabled
	if nodeB.discovery.IsEnabled() {
		t.Fatal("expected discovery disabled in stealth mode")
	}

	// Pair A -> B using 6-digit SPAKE2 code
	code, _, err := pmB.GenerateCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.PairWithPeer(context.Background(), nodeB.ListenAddr(), code, "node-a", config.RoleWorker); err != nil {
		t.Fatalf("PairWithPeer failed: %v", err)
	}
	// Promote A to worker on B
	tpA, ok := nodeB.trust.Get(idA.PeerID())
	if !ok {
		t.Fatal("expected A in B trust store")
	}
	tpA.Role = config.RoleWorker
	_ = nodeB.trust.Upsert(tpA)

	// Negative SSRF check: unallocated loopback port must be rejected
	badTun, err := nodeA.OpenRPCTunnel(idB.PeerID(), nodeB.ListenAddr(), unallocPort)
	if err != nil {
		t.Fatal(err)
	}
	defer badTun.Close()
	badConn, err := net.DialTimeout("tcp", badTun.LocalAddr, 3*time.Second)
	if err == nil {
		_, _ = fmt.Fprintln(badConn, "ssrf-probe")
		if bufio.NewScanner(badConn).Scan() {
			t.Fatal("expected unallocated loopback port to be rejected by SSRF guard")
		}
		_ = badConn.Close()
	}

	// Allocate rpcPort legitimately via RequestRPCAlloc, then test tunnel
	allocResp, err := nodeA.RequestRPCAlloc(context.Background(), idB.PeerID(), nodeB.ListenAddr(), RPCAllocRequest{TaskID: "t1", MaxMemMB: 1024})
	if err != nil || !allocResp.OK || allocResp.Port != rpcPort {
		t.Fatalf("RequestRPCAlloc failed: %+v %v", allocResp, err)
	}

	// Open 1:1 mTLS RPC tunnel A -> B -> loopback echo
	tun, err := nodeA.OpenRPCTunnel(idB.PeerID(), nodeB.ListenAddr(), rpcPort)
	if err != nil {
		t.Fatalf("OpenRPCTunnel: %v", err)
	}
	defer tun.Close()

	c, err := net.DialTimeout("tcp", tun.LocalAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintln(c, "tensor-ping")
	sc := bufio.NewScanner(c)
	if !sc.Scan() || sc.Text() != "echo:tensor-ping" {
		t.Fatalf("unexpected tunnel echo: %q", sc.Text())
	}
	_ = c.Close()

	// Instant revocation on B must reject A immediately
	if err := nodeB.RevokePeer(idA.PeerID(), "test_revoke"); err != nil {
		t.Fatal(err)
	}
	if err := nodeA.SendHeartbeat(context.Background(), idB.PeerID(), nodeB.ListenAddr(), HeartbeatPayload{PeerID: idA.PeerID()}); err == nil {
		t.Fatal("expected revoked peer heartbeat to fail")
	}
	_ = trustA
}
