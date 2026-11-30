package fabric

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

type RemotePeerState struct {
	Peer       config.TrustedPeer `json:"peer"`
	Heartbeat  *HeartbeatPayload  `json:"heartbeat,omitempty"`
	Links      []LinkMetric       `json:"links,omitempty"`
	Online     bool               `json:"online"`
	LastSeenAt string             `json:"last_seen_at,omitempty"`
}

type MeshNode struct {
	identity  *security.Identity
	trust     *security.TrustStore
	revoked   *security.RevocationStore
	pairing   *security.PairingManager
	penalty   *security.PenaltyTracker
	audit     *security.AuditLogger
	panicCtrl *security.PanicController
	guardSM   *guard.StateMachine
	selector  *LinkSelector
	discovery *DiscoveryService

	mu             sync.RWMutex
	ln             net.Listener
	listenAddr     string
	activeConns    map[string]map[net.Conn]struct{}
	remoteState    map[string]*HeartbeatPayload
	remoteSeen     map[string]time.Time
	allocatedPorts map[int]string
	allocatedTasks map[string]struct {
		peerID string
		port   int
	}
	closerOnce   sync.Once
	acceptWorker atomic.Bool

	tunnelsMu sync.Mutex
	tunnels   map[string][]*RPCTunnel

	relayMu      sync.Mutex
	relayCancels map[string]context.CancelFunc

	onRPCAlloc     func(req RPCAllocRequest) RPCAllocResponse
	onRPCRelease   func(req RPCReleaseRequest)
	onWANInfer     func(ctx context.Context, rawBody []byte) (int, []byte, error)
	localHeartbeat func() HeartbeatPayload
	localGWAddr    string
}

type MeshDeps struct {
	Identity       *security.Identity
	Trust          *security.TrustStore
	Revoked        *security.RevocationStore
	Pairing        *security.PairingManager
	Penalty        *security.PenaltyTracker
	Audit          *security.AuditLogger
	PanicCtrl      *security.PanicController
	GuardSM        *guard.StateMachine
	LocalGWAddr    string
	OnRPCAlloc     func(req RPCAllocRequest) RPCAllocResponse
	OnRPCRelease   func(req RPCReleaseRequest)
	OnWANInfer     func(ctx context.Context, rawBody []byte) (int, []byte, error)
	LocalHeartbeat func() HeartbeatPayload
}

func NewMeshNode(deps MeshDeps) *MeshNode {
	mn := &MeshNode{
		identity:     deps.Identity,
		trust:        deps.Trust,
		revoked:      deps.Revoked,
		pairing:      deps.Pairing,
		penalty:      deps.Penalty,
		audit:        deps.Audit,
		panicCtrl:    deps.PanicCtrl,
		guardSM:      deps.GuardSM,
		selector:     NewLinkSelector(),
		activeConns:    make(map[string]map[net.Conn]struct{}),
		remoteState:    make(map[string]*HeartbeatPayload),
		remoteSeen:     make(map[string]time.Time),
		allocatedPorts: make(map[int]string),
		allocatedTasks: make(map[string]struct {
			peerID string
			port   int
		}),
		tunnels: make(map[string][]*RPCTunnel),
		relayCancels:   make(map[string]context.CancelFunc),
		localGWAddr:    deps.LocalGWAddr,
		onRPCAlloc:     deps.OnRPCAlloc,
		onRPCRelease:   deps.OnRPCRelease,
		onWANInfer:     deps.OnWANInfer,
		localHeartbeat: deps.LocalHeartbeat,
	}
	return mn
}

func (mn *MeshNode) Start(listenAddr string, secMode config.SecurityMode) error {
	if mn.panicCtrl.IsActive() {
		return errors.New("cannot start mesh listener while panic.lock is active")
	}
	baseLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	mn.mu.Lock()
	mn.ln = baseLn
	mn.listenAddr = baseLn.Addr().String()
	_, portStr, _ := net.SplitHostPort(mn.listenAddr)
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	mn.discovery = NewDiscoveryService(port)
	mn.mu.Unlock()

	if secMode != config.SecurityStealth {
		_ = mn.discovery.SetEnabled(true)
	}

	mn.closerOnce.Do(func() {
		mn.panicCtrl.RegisterCloser(func() {
			mn.Close()
		})
	})

	go mn.acceptLoop(baseLn)
	return nil
}

func (mn *MeshNode) ListenAddr() string {
	mn.mu.RLock()
	defer mn.mu.RUnlock()
	return mn.listenAddr
}

func (mn *MeshNode) SetStealth(stealth bool) error {
	mn.mu.RLock()
	ds := mn.discovery
	mn.mu.RUnlock()
	if ds == nil {
		return nil
	}
	return ds.SetEnabled(!stealth)
}

func (mn *MeshNode) DiscoveredLAN() []DiscoveredNode {
	mn.mu.RLock()
	ds := mn.discovery
	mn.mu.RUnlock()
	if ds == nil {
		return nil
	}
	return ds.List()
}

func (mn *MeshNode) Selector() *LinkSelector { return mn.selector }

func (mn *MeshNode) SetAcceptWorkerPairing(allow bool) {
	mn.acceptWorker.Store(allow)
}

func (mn *MeshNode) Close() {
	mn.DisconnectAllRelays()
	mn.mu.Lock()
	if mn.discovery != nil {
		_ = mn.discovery.SetEnabled(false)
	}
	if mn.ln != nil {
		_ = mn.ln.Close()
		mn.ln = nil
	}
	for pid, conns := range mn.activeConns {
		for c := range conns {
			_ = c.Close()
		}
		delete(mn.activeConns, pid)
	}
	mn.mu.Unlock()

	mn.tunnelsMu.Lock()
	for pid, list := range mn.tunnels {
		for _, rt := range list {
			rt.Close()
		}
		delete(mn.tunnels, pid)
	}
	mn.tunnelsMu.Unlock()
}

// RevokePeer immediately revokes trust, closes all live connections and tears down RPC tunnels.
func (mn *MeshNode) RevokePeer(peerID, reason string) error {
	spki := ""
	if tp, ok := mn.trust.Get(peerID); ok {
		spki = tp.SPKISHA256
	}
	if err := mn.revoked.Revoke(peerID, spki, reason); err != nil {
		return err
	}
	_ = mn.trust.Remove(peerID)

	mn.mu.Lock()
	for c := range mn.activeConns[peerID] {
		_ = c.Close()
	}
	delete(mn.activeConns, peerID)
	delete(mn.remoteState, peerID)
	mn.mu.Unlock()

	mn.tunnelsMu.Lock()
	for _, rt := range mn.tunnels[peerID] {
		rt.Close()
	}
	delete(mn.tunnels, peerID)
	mn.tunnelsMu.Unlock()

	mn.audit.Log(security.AuditEvent{
		Event: "peer_revoked",
		Peer:  peerID,
		Err:   reason,
	})
	return nil
}

func (mn *MeshNode) acceptLoop(baseLn net.Listener) {
	// Accept with requireTrusted=false at TLS layer so ALPN "aethermesh-pair/1" can run SPAKE2;
	// for ALPN "aethermesh/1" we immediately enforce TrustStore membership after handshake!
	tlsCfg := mn.identity.ServerTLSConfig(false, security.ALPNMesh, security.ALPNPair)
	for {
		rawConn, err := baseLn.Accept()
		if err != nil {
			return
		}
		if mn.panicCtrl.IsActive() {
			_ = rawConn.Close()
			return
		}
		remoteIP, _, _ := net.SplitHostPort(rawConn.RemoteAddr().String())
		if mn.penalty.IsBlocked(remoteIP) {
			_ = rawConn.Close()
			continue
		}
		go mn.handleIncoming(tls.Server(rawConn, tlsCfg), remoteIP)
	}
}

func (mn *MeshNode) handleIncoming(conn *tls.Conn, remoteIP string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := conn.Handshake(); err != nil {
		mn.penalty.Record(remoteIP, "", "", security.ReasonAuthFail)
		return
	}
	_ = conn.SetDeadline(time.Time{})

	peerID, spki, err := security.ExtractPeerFromConn(conn)
	if err != nil {
		mn.penalty.Record(remoteIP, "", "", security.ReasonAuthFail)
		return
	}
	if mn.penalty.IsBlocked(peerID) || mn.revoked.IsRevoked(peerID, spki) {
		return
	}

	proto := conn.ConnectionState().NegotiatedProtocol
	if proto == security.ALPNPair {
		mn.handleIncomingPairing(conn, peerID, spki, remoteIP)
		return
	}

	tp, ok := mn.trust.Get(peerID)
	if !ok || tp.SPKISHA256 != spki {
		mn.penalty.Record(remoteIP, peerID, spki, security.ReasonAuthFail)
		mn.audit.Log(security.AuditEvent{Event: "auth_rejected", Peer: peerID, Dir: "in", Err: "untrusted"})
		return
	}

	mn.trackConn(peerID, conn, true)
	defer mn.trackConn(peerID, conn, false)

	// Read 1-byte stream type
	var stBuf [1]byte
	_ = conn.SetReadDeadline(time.Now().Add(ControlReadTimeout))
	if _, err := io.ReadFull(conn, stBuf[:]); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	switch stBuf[0] {
	case StreamControl:
		mn.serveControlStream(conn, tp)
	case StreamBench:
		mn.serveBenchStream(conn)
	case StreamRPCTunnel:
		mn.serveRPCTunnelStream(conn, tp)
	case StreamHTTPProxy:
		mn.serveHTTPProxyStream(conn, tp)
	case StreamWANInfer:
		mn.serveWANInferStream(conn, tp)
	default:
		mn.penalty.Record(peerID, peerID, spki, security.ReasonUnknownProto)
	}
}

func (mn *MeshNode) trackConn(peerID string, c net.Conn, add bool) {
	mn.mu.Lock()
	defer mn.mu.Unlock()
	if add {
		if mn.activeConns[peerID] == nil {
			mn.activeConns[peerID] = make(map[net.Conn]struct{})
		}
		mn.activeConns[peerID][c] = struct{}{}
	} else if m := mn.activeConns[peerID]; m != nil {
		delete(m, c)
	}
}

func (mn *MeshNode) handleIncomingPairing(conn *tls.Conn, peerID, spki, remoteIP string) {
	if mn.panicCtrl.IsActive() {
		return
	}
	mn.trackConn(peerID, conn, true)
	defer mn.trackConn(peerID, conn, false)
	sourceKey := remoteIP + "|" + peerID
	code, err := mn.pairing.BeginAttempt(sourceKey)
	if err != nil {
		_ = WriteJSONFrame(conn, map[string]string{"err": "pairing failed"})
		return
	}
	cs := conn.ConnectionState()
	exp, err := cs.ExportKeyingMaterial("mobiusmesh-pair-v1", nil, 32)
	if err != nil {
		return
	}
	defer security.ZeroBytes(exp)

	var req struct {
		Share       []byte `json:"share"`
		DisplayName string `json:"display_name"`
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := ReadJSONFrame(conn, &req); err != nil {
		mn.pairing.RecordResult(sourceKey, false)
		return
	}

	sess, err := security.NewSPAKE2Session(security.SideResponder, code, []byte(peerID), []byte(mn.identity.PeerID()), exp)
	if err != nil {
		mn.pairing.RecordResult(sourceKey, false)
		return
	}
	confirmMine, confirmExpected, err := sess.Finish(req.Share)
	if err != nil {
		mn.pairing.RecordResult(sourceKey, false)
		return
	}
	if err := WriteJSONFrame(conn, map[string]any{
		"share":   sess.PublicBytes(),
		"confirm": confirmMine,
	}); err != nil {
		mn.pairing.RecordResult(sourceKey, false)
		return
	}

	var ack struct {
		Confirm []byte `json:"confirm"`
		Addr    string `json:"addr"`
	}
	if err := ReadJSONFrame(conn, &ack); err != nil || !security.VerifyConfirm(ack.Confirm, confirmExpected) {
		mn.pairing.RecordResult(sourceKey, false)
		mn.penalty.Record(remoteIP, peerID, spki, security.ReasonAuthFail)
		mn.audit.Log(security.AuditEvent{Event: "pair_failed", Peer: peerID, Dir: "in"})
		return
	}

	mn.pairing.RecordResult(sourceKey, true)
	name := req.DisplayName
	if name == "" {
		name = security.ShortID(peerID)
	}
	var addrs []string
	if ack.Addr != "" {
		h, p, err := net.SplitHostPort(ack.Addr)
		if err == nil && p != "" && (h == "" || h == "0.0.0.0" || h == "::") {
			addrs = []string{net.JoinHostPort(remoteIP, p)}
		} else {
			addrs = []string{ack.Addr}
		}
	}
	assignedRole := config.RoleClientOnly
	if mn.acceptWorker.Load() {
		assignedRole = config.RoleWorker
	}
	_ = mn.trust.Upsert(config.TrustedPeer{
		PeerID:      peerID,
		SPKISHA256:  spki,
		DisplayName: name,
		Role:        assignedRole,
		Addresses:   addrs,
	})
	mn.audit.Log(security.AuditEvent{Event: "pair_success", Peer: peerID, Role: string(assignedRole), Dir: "in"})
}

func (mn *MeshNode) PairWithPeer(ctx context.Context, addr, code, displayName string, role config.PeerRole) (config.TrustedPeer, error) {
	if mn.panicCtrl.IsActive() {
		return config.TrustedPeer{}, errors.New("node in panic quarantine")
	}
	if err := config.ValidateRole(role); err != nil {
		return config.TrustedPeer{}, err
	}
	rawConn, err := mn.dialRawAddr(ctx, addr, 10*time.Second)
	if err != nil {
		return config.TrustedPeer{}, err
	}
	conn := tls.Client(rawConn, mn.identity.ClientTLSConfig("", false, security.ALPNPair))
	defer conn.Close()
	if err := conn.HandshakeContext(ctx); err != nil {
		return config.TrustedPeer{}, err
	}
	peerID, spki, err := security.ExtractPeerFromConn(conn)
	if err != nil {
		return config.TrustedPeer{}, err
	}
	cs := conn.ConnectionState()
	exp, err := cs.ExportKeyingMaterial("mobiusmesh-pair-v1", nil, 32)
	if err != nil {
		return config.TrustedPeer{}, err
	}
	defer security.ZeroBytes(exp)

	sess, err := security.NewSPAKE2Session(security.SideInitiator, code, []byte(mn.identity.PeerID()), []byte(peerID), exp)
	if err != nil {
		return config.TrustedPeer{}, err
	}
	if err := WriteJSONFrame(conn, map[string]any{
		"share":        sess.PublicBytes(),
		"display_name": displayName,
	}); err != nil {
		return config.TrustedPeer{}, err
	}
	var resp struct {
		Share   []byte `json:"share"`
		Confirm []byte `json:"confirm"`
		Err     string `json:"err"`
	}
	if err := ReadJSONFrame(conn, &resp); err != nil {
		return config.TrustedPeer{}, errors.New("pairing failed")
	}
	if resp.Err != "" {
		return config.TrustedPeer{}, errors.New(resp.Err)
	}
	confirmMine, confirmExpected, err := sess.Finish(resp.Share)
	if err != nil || !security.VerifyConfirm(resp.Confirm, confirmExpected) {
		return config.TrustedPeer{}, errors.New("pairing verification failed")
	}
	if err := WriteJSONFrame(conn, map[string]any{
		"confirm": confirmMine,
		"addr":    mn.ListenAddr(),
	}); err != nil {
		return config.TrustedPeer{}, err
	}

	tp := config.TrustedPeer{
		PeerID:      peerID,
		SPKISHA256:  spki,
		DisplayName: addr,
		Role:        role,
		Addresses:   []string{addr},
	}
	if err := mn.trust.Upsert(tp); err != nil {
		return config.TrustedPeer{}, err
	}
	mn.audit.Log(security.AuditEvent{Event: "pair_success", Peer: peerID, Role: string(role), Dir: "out"})
	return tp, nil
}

func (mn *MeshNode) serveControlStream(conn *tls.Conn, tp config.TrustedPeer) {
	_ = conn.SetReadDeadline(time.Now().Add(ControlReadTimeout))
	var msg ControlMsg
	if err := ReadJSONFrame(conn, &msg); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	switch msg.Type {
	case "heartbeat":
		var hb HeartbeatPayload
		if json.Unmarshal(msg.Payload, &hb) == nil {
			hb.PeerID = tp.PeerID
			mn.mu.Lock()
			mn.remoteState[tp.PeerID] = &hb
			mn.remoteSeen[tp.PeerID] = time.Now().UTC()
			mn.mu.Unlock()
		}
		if mn.localHeartbeat != nil {
			_ = WriteJSONFrame(conn, ControlMsg{Type: "heartbeat_ack", Payload: mustJSON(mn.localHeartbeat())})
		} else {
			_ = WriteJSONFrame(conn, ControlMsg{Type: "ok"})
		}
	case "rpc_alloc":
		if tp.Role != config.RoleWorker {
			_ = WriteJSONFrame(conn, ControlMsg{Type: "rpc_alloc_resp", Payload: mustJSON(RPCAllocResponse{OK: false, Error: "peer role forbidden"})})
			return
		}
		g := mn.guardSM.Snapshot()
		if g.State != guard.StateReady && g.State != guard.StateBusy {
			_ = WriteJSONFrame(conn, ControlMsg{Type: "rpc_alloc_resp", Payload: mustJSON(RPCAllocResponse{OK: false, Error: "guard state " + string(g.State)})})
			return
		}
		var req RPCAllocRequest
		if json.Unmarshal(msg.Payload, &req) != nil {
			return
		}
		if mn.onRPCAlloc == nil {
			_ = WriteJSONFrame(conn, ControlMsg{Type: "rpc_alloc_resp", Payload: mustJSON(RPCAllocResponse{OK: false, Error: "rpc executor unavailable"})})
			return
		}
		resp := mn.onRPCAlloc(req)
		if resp.OK && resp.Port > 0 {
			mn.mu.Lock()
			mn.allocatedPorts[resp.Port] = tp.PeerID
			mn.allocatedTasks[req.TaskID] = struct {
				peerID string
				port   int
			}{peerID: tp.PeerID, port: resp.Port}
			mn.mu.Unlock()
		}
		_ = WriteJSONFrame(conn, ControlMsg{Type: "rpc_alloc_resp", Payload: mustJSON(resp)})
	case "rpc_release":
		if tp.Role != config.RoleWorker {
			return
		}
		var req RPCReleaseRequest
		if json.Unmarshal(msg.Payload, &req) == nil && mn.onRPCRelease != nil {
			mn.mu.Lock()
			alloc, ok := mn.allocatedTasks[req.TaskID]
			if ok && alloc.peerID == tp.PeerID {
				delete(mn.allocatedTasks, req.TaskID)
				delete(mn.allocatedPorts, alloc.port)
			} else {
				ok = false
			}
			mn.mu.Unlock()
			if ok {
				mn.onRPCRelease(req)
			}
		}
		_ = WriteJSONFrame(conn, ControlMsg{Type: "ok"})
	}
}

func (mn *MeshNode) serveBenchStream(conn *tls.Conn) {
	// Echo 1 byte ping, then optionally drain/echo up to 1 MiB for RTT/BW measurement.
	buf := make([]byte, 64*1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	_, _ = conn.Write(buf[:n])
}

func (mn *MeshNode) serveRPCTunnelStream(conn *tls.Conn, tp config.TrustedPeer) {
	if tp.Role != config.RoleWorker || mn.panicCtrl.IsActive() {
		return
	}
	g := mn.guardSM.Snapshot()
	if g.State != guard.StateReady && g.State != guard.StateBusy {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])
	mn.mu.RLock()
	owner, allocated := mn.allocatedPorts[port]
	mn.mu.RUnlock()
	if !allocated || owner != tp.PeerID {
		mn.penalty.Record(tp.PeerID, tp.PeerID, tp.SPKISHA256, security.ReasonRPCFault)
		return
	}
	// Strictly loopback-only!
	target, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return
	}
	defer target.Close()
	if tc, ok := target.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	mn.audit.Log(security.AuditEvent{Event: "rpc_tunnel_open", Peer: tp.PeerID, Transport: "mtls-tcp", Dir: "in"})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(target, conn, buf)
		_ = target.Close()
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(conn, target, buf)
		_ = conn.Close()
	}()
	wg.Wait()
}

func (mn *MeshNode) serveHTTPProxyStream(conn *tls.Conn, tp config.TrustedPeer) {
	// Loopback gateway HTTP forwarding is disabled until explicit per-route remote auth is added in M5.
	_ = http.StatusForbidden
}

func (mn *MeshNode) SendHeartbeat(ctx context.Context, peerID, addr string, hb HeartbeatPayload) error {
	if mn.panicCtrl.IsActive() {
		return errors.New("panic active")
	}
	raw, err := mn.dialRawAddr(ctx, addr, 4*time.Second)
	if err != nil {
		return err
	}
	conn := tls.Client(raw, mn.identity.ClientTLSConfig(peerID, true, security.ALPNMesh))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{StreamControl}); err != nil {
		return err
	}
	start := time.Now()
	if err := WriteJSONFrame(conn, ControlMsg{Type: "heartbeat", Payload: mustJSON(hb)}); err != nil {
		return err
	}
	var resp ControlMsg
	if err := ReadJSONFrame(conn, &resp); err != nil {
		return err
	}
	if resp.Type == "heartbeat_ack" && len(resp.Payload) > 0 {
		var remoteHB HeartbeatPayload
		if json.Unmarshal(resp.Payload, &remoteHB) == nil {
			remoteHB.PeerID = peerID
			mn.mu.Lock()
			mn.remoteState[peerID] = &remoteHB
			mn.remoteSeen[peerID] = time.Now().UTC()
			mn.mu.Unlock()
		}
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	bw := 1000.0
	if strings.HasPrefix(addr, "169.254.") {
		bw = 20000.0
	}
	mn.selector.RecordMetric(peerID, LinkMetric{
		Addr:          addr,
		Kind:          inferKind(addr),
		RTTMs:         rtt,
		BandwidthMbps: bw,
	})
	return nil
}

func (mn *MeshNode) RequestRPCAlloc(ctx context.Context, peerID, addr string, req RPCAllocRequest) (RPCAllocResponse, error) {
	raw, err := mn.dialRawAddr(ctx, addr, 5*time.Second)
	if err != nil {
		return RPCAllocResponse{}, err
	}
	conn := tls.Client(raw, mn.identity.ClientTLSConfig(peerID, true, security.ALPNMesh))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		return RPCAllocResponse{}, err
	}
	if _, err := conn.Write([]byte{StreamControl}); err != nil {
		return RPCAllocResponse{}, err
	}
	if err := WriteJSONFrame(conn, ControlMsg{Type: "rpc_alloc", Payload: mustJSON(req)}); err != nil {
		return RPCAllocResponse{}, err
	}
	var respMsg ControlMsg
	if err := ReadJSONFrame(conn, &respMsg); err != nil {
		return RPCAllocResponse{}, err
	}
	var out RPCAllocResponse
	if err := json.Unmarshal(respMsg.Payload, &out); err != nil {
		return RPCAllocResponse{}, err
	}
	return out, nil
}

func (mn *MeshNode) RequestRPCRelease(ctx context.Context, peerID, addr, taskID string) {
	raw, err := mn.dialRawAddr(ctx, addr, 3*time.Second)
	if err != nil {
		return
	}
	conn := tls.Client(raw, mn.identity.ClientTLSConfig(peerID, true, security.ALPNMesh))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if conn.HandshakeContext(ctx) != nil {
		return
	}
	_, _ = conn.Write([]byte{StreamControl})
	_ = WriteJSONFrame(conn, ControlMsg{Type: "rpc_release", Payload: mustJSON(RPCReleaseRequest{TaskID: taskID})})
}

func (mn *MeshNode) PeerStates() []RemotePeerState {
	peers := mn.trust.List()
	mn.mu.RLock()
	defer mn.mu.RUnlock()
	now := time.Now().UTC()
	out := make([]RemotePeerState, 0, len(peers))
	for _, p := range peers {
		hb := mn.remoteState[p.PeerID]
		seen := mn.remoteSeen[p.PeerID]
		online := !seen.IsZero() && now.Sub(seen) < 35*time.Second
		var seenStr string
		if !seen.IsZero() {
			seenStr = seen.Format(time.RFC3339)
		}
		out = append(out, RemotePeerState{
			Peer:       p,
			Heartbeat:  hb,
			Links:      mn.selector.AllForPeer(p.PeerID),
			Online:     online,
			LastSeenAt: seenStr,
		})
	}
	return out
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
