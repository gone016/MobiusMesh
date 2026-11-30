package fabric

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/config"
	"github.com/mobiusmesh/mobiusmesh/internal/guard"
	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

const (
	relayProtoPrefix  = "mobiusmesh-relay-v1"
	maxActiveCircuits = 64
	maxRelayPeers     = 512
	maxWANInferBytes  = 4 * 1024 * 1024 // 4 MiB cap for request-level WAN inference
	relayAcceptWait   = 12 * time.Second
)

type relayChallenge struct {
	Nonce string `json:"nonce"`
}

type relayReq struct {
	Op           string `json:"op"` // "register" | "dial" | "accept"
	PeerID       string `json:"peer_id"`
	TargetPeerID string `json:"target_peer_id,omitempty"`
	CircuitID    string `json:"circuit_id,omitempty"`
	SPKIDER      []byte `json:"spki_der"`
	Sig          []byte `json:"sig"`
}

type relayResp struct {
	Op         string `json:"op,omitempty"` // "incoming" on control stream
	OK         bool   `json:"ok,omitempty"`
	CircuitID  string `json:"circuit_id,omitempty"`
	FromPeerID string `json:"from_peer_id,omitempty"`
	Error      string `json:"error,omitempty"`
}

type RelayStats struct {
	Listening       bool  `json:"listening"`
	RegisteredPeers int   `json:"registered_peers"`
	ActiveCircuits  int64 `json:"active_circuits"`
}

type ipBucket struct {
	tokens float64
	last   time.Time
}

type ipRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*ipBucket
	rate    float64 // tokens per second
	burst   float64
}

func newIPRateLimiter(perMin, burst int) *ipRateLimiter {
	return &ipRateLimiter{
		buckets: make(map[string]*ipBucket),
		rate:    float64(perMin) / 60.0,
		burst:   float64(burst),
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) > 4096 {
			for k, v := range l.buckets {
				if now.Sub(v.last) > 5*time.Minute {
					delete(l.buckets, k)
				}
			}
		}
		l.buckets[ip] = &ipBucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

type pendingCircuit struct {
	id         string
	fromPeerID string
	targetPeer string
	ch         chan net.Conn
}

type registeredPeer struct {
	conn net.Conn
	mu   sync.Mutex
}

// RelayServer is a zero-plaintext-visibility pure-Go TLS 1.3 circuit relay.
// It only verifies Ed25519 PeerID identity for routing and splices opaque bytes;
// peers run end-to-end SPKI-pinned mTLS 1.3 inside each circuit.
type RelayServer struct {
	mu         sync.Mutex
	ln         net.Listener
	addr       string
	tlsCfg     *tls.Config
	limiter    *ipRateLimiter
	peers      map[string]*registeredPeer
	pending    map[string]*pendingCircuit
	circuits   atomic.Int64
	closed     atomic.Bool
}

func NewRelayServer() (*RelayServer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &RelayServer{
		tlsCfg: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		},
		limiter: newIPRateLimiter(60, 20),
		peers:   make(map[string]*registeredPeer),
		pending: make(map[string]*pendingCircuit),
	}, nil
}

func (rs *RelayServer) Start(listenAddr string) (string, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	rs.mu.Lock()
	rs.ln = ln
	rs.addr = ln.Addr().String()
	rs.mu.Unlock()
	go rs.acceptLoop(ln)
	return rs.addr, nil
}

func (rs *RelayServer) Addr() string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.addr
}

func (rs *RelayServer) Stats() RelayStats {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return RelayStats{
		Listening:       rs.ln != nil && !rs.closed.Load(),
		RegisteredPeers: len(rs.peers),
		ActiveCircuits:  rs.circuits.Load(),
	}
}

func (rs *RelayServer) Close() {
	rs.closed.Store(true)
	rs.mu.Lock()
	if rs.ln != nil {
		_ = rs.ln.Close()
		rs.ln = nil
	}
	for pid, rp := range rs.peers {
		_ = rp.conn.Close()
		delete(rs.peers, pid)
	}
	for cid, pc := range rs.pending {
		close(pc.ch)
		delete(rs.pending, cid)
	}
	rs.mu.Unlock()
}

func (rs *RelayServer) acceptLoop(ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		ip, _, _ := net.SplitHostPort(raw.RemoteAddr().String())
		if !rs.limiter.allow(ip) {
			_ = raw.Close()
			continue
		}
		go rs.handleConn(tls.Server(raw, rs.tlsCfg))
	}
}

func relaySignPayload(op, peerID, targetPeerID, circuitID, nonce string) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%s|%s|%s", relayProtoPrefix, op, peerID, targetPeerID, circuitID, nonce))
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (rs *RelayServer) handleConn(conn *tls.Conn) {
	if rs.closed.Load() {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return
	}
	nonce := randomHex(24)
	if err := WriteJSONFrame(conn, relayChallenge{Nonce: nonce}); err != nil {
		_ = conn.Close()
		return
	}
	var req relayReq
	if err := ReadJSONFrame(conn, &req); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	verifiedPeerID, ok := security.VerifyEd25519(req.SPKIDER, relaySignPayload(req.Op, req.PeerID, req.TargetPeerID, req.CircuitID, nonce), req.Sig)
	if !ok || verifiedPeerID != req.PeerID {
		_ = WriteJSONFrame(conn, relayResp{Error: "invalid peer signature"})
		_ = conn.Close()
		return
	}

	switch req.Op {
	case "register":
		rs.handleRegister(conn, verifiedPeerID)
	case "dial":
		rs.handleDial(conn, verifiedPeerID, req.TargetPeerID)
	case "accept":
		rs.handleAccept(conn, verifiedPeerID, req.CircuitID)
	default:
		_ = WriteJSONFrame(conn, relayResp{Error: "unknown op"})
		_ = conn.Close()
	}
}

func (rs *RelayServer) handleRegister(conn net.Conn, peerID string) {
	rs.mu.Lock()
	if len(rs.peers) >= maxRelayPeers {
		if _, exists := rs.peers[peerID]; !exists {
			rs.mu.Unlock()
			_ = WriteJSONFrame(conn, relayResp{Error: "relay peer capacity full"})
			_ = conn.Close()
			return
		}
	}
	if old, exists := rs.peers[peerID]; exists {
		_ = old.conn.Close()
	}
	rp := &registeredPeer{conn: conn}
	rs.peers[peerID] = rp
	rs.mu.Unlock()

	rp.mu.Lock()
	err := WriteJSONFrame(conn, relayResp{OK: true})
	rp.mu.Unlock()
	if err != nil {
		_ = conn.Close()
		return
	}

	// Hold control connection until closed by peer or replaced.
	buf := make([]byte, 64)
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	rs.mu.Lock()
	if cur, exists := rs.peers[peerID]; exists && cur == rp {
		delete(rs.peers, peerID)
	}
	rs.mu.Unlock()
	_ = conn.Close()
}

func (rs *RelayServer) handleDial(dialerConn net.Conn, fromPeer, targetPeer string) {
	if targetPeer == "" || targetPeer == fromPeer {
		_ = WriteJSONFrame(dialerConn, relayResp{Error: "invalid target peer"})
		_ = dialerConn.Close()
		return
	}
	if rs.circuits.Load() >= maxActiveCircuits {
		_ = WriteJSONFrame(dialerConn, relayResp{Error: "relay circuit limit reached"})
		_ = dialerConn.Close()
		return
	}

	rs.mu.Lock()
	if int(rs.circuits.Load())+len(rs.pending) >= maxActiveCircuits {
		rs.mu.Unlock()
		_ = WriteJSONFrame(dialerConn, relayResp{Error: "relay circuit capacity full"})
		_ = dialerConn.Close()
		return
	}
	targetRP, online := rs.peers[targetPeer]
	if !online {
		rs.mu.Unlock()
		_ = WriteJSONFrame(dialerConn, relayResp{Error: "target peer offline on relay"})
		_ = dialerConn.Close()
		return
	}
	cid := randomHex(16)
	pc := &pendingCircuit{
		id:         cid,
		fromPeerID: fromPeer,
		targetPeer: targetPeer,
		ch:         make(chan net.Conn, 1),
	}
	rs.pending[cid] = pc
	rs.mu.Unlock()

	targetRP.mu.Lock()
	_ = targetRP.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	notifyErr := WriteJSONFrame(targetRP.conn, relayResp{
		Op:         "incoming",
		CircuitID:  cid,
		FromPeerID: fromPeer,
	})
	_ = targetRP.conn.SetWriteDeadline(time.Time{})
	targetRP.mu.Unlock()
	if notifyErr != nil {
		rs.mu.Lock()
		delete(rs.pending, cid)
		rs.mu.Unlock()
		_ = WriteJSONFrame(dialerConn, relayResp{Error: "failed to notify target peer"})
		_ = dialerConn.Close()
		return
	}

	timer := time.NewTimer(relayAcceptWait)
	defer timer.Stop()

	var targetConn net.Conn
	select {
	case c, ok := <-pc.ch:
		if !ok || c == nil {
			_ = dialerConn.Close()
			return
		}
		targetConn = c
	case <-timer.C:
		rs.mu.Lock()
		delete(rs.pending, cid)
		rs.mu.Unlock()
		_ = WriteJSONFrame(dialerConn, relayResp{Error: "relay accept timeout"})
		_ = dialerConn.Close()
		return
	}

	if err := WriteJSONFrame(dialerConn, relayResp{OK: true, CircuitID: cid}); err != nil {
		_ = dialerConn.Close()
		_ = targetConn.Close()
		return
	}
	if err := WriteJSONFrame(targetConn, relayResp{OK: true, CircuitID: cid}); err != nil {
		_ = dialerConn.Close()
		_ = targetConn.Close()
		return
	}

	rs.circuits.Add(1)
	defer rs.circuits.Add(-1)
	spliceConns(dialerConn, targetConn)
}

func (rs *RelayServer) handleAccept(targetConn net.Conn, peerID, cid string) {
	rs.mu.Lock()
	pc, ok := rs.pending[cid]
	if !ok || pc.targetPeer != peerID {
		rs.mu.Unlock()
		_ = WriteJSONFrame(targetConn, relayResp{Error: "circuit not found"})
		_ = targetConn.Close()
		return
	}
	delete(rs.pending, cid)
	rs.mu.Unlock()

	select {
	case pc.ch <- targetConn:
	default:
		_ = targetConn.Close()
	}
}

func spliceConns(a, b net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// ParseRelayAddr parses "relay://host:port/mm_xxxx" into (relayHostPort, targetPeerID, true).
func ParseRelayAddr(addr string) (relayAddr, targetPeerID string, ok bool) {
	if !strings.HasPrefix(addr, "relay://") {
		return "", "", false
	}
	rest := strings.TrimPrefix(addr, "relay://")
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 || idx >= len(rest)-1 {
		return "", "", false
	}
	return rest[:idx], rest[idx+1:], true
}

// FormatRelayAddr constructs a canonical relay address string.
func FormatRelayAddr(relayAddr, targetPeerID string) string {
	return fmt.Sprintf("relay://%s/%s", strings.TrimPrefix(relayAddr, "relay://"), targetPeerID)
}

func dialRelayTLS(ctx context.Context, relayAddr string) (*tls.Conn, relayChallenge, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", relayAddr)
	if err != nil {
		return nil, relayChallenge{}, err
	}
	// Outer relay wrapper encrypts PeerID signaling; inner mTLS 1.3 enforces strict SPKI pinning.
	conn := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // outer transport obfuscation only; inner stream is SPKI-pinned mTLS
	})
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, relayChallenge{}, err
	}
	var ch relayChallenge
	if err := ReadJSONFrame(conn, &ch); err != nil {
		_ = conn.Close()
		return nil, relayChallenge{}, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, ch, nil
}

func (mn *MeshNode) signRelayReq(op, targetPeerID, circuitID, nonce string) (relayReq, error) {
	pid := mn.identity.PeerID()
	spki, sig, err := mn.identity.SignEd25519(relaySignPayload(op, pid, targetPeerID, circuitID, nonce))
	if err != nil {
		return relayReq{}, err
	}
	return relayReq{
		Op:           op,
		PeerID:       pid,
		TargetPeerID: targetPeerID,
		CircuitID:    circuitID,
		SPKIDER:      spki,
		Sig:          sig,
	}, nil
}

// DialViaRelay dials targetPeerID through relayAddr and returns a raw spliced net.Conn ready for mTLS.
func (mn *MeshNode) DialViaRelay(ctx context.Context, relayAddr, targetPeerID string) (net.Conn, error) {
	if mn.panicCtrl.IsActive() {
		return nil, errors.New("panic active")
	}
	conn, ch, err := dialRelayTLS(ctx, relayAddr)
	if err != nil {
		return nil, err
	}
	req, err := mn.signRelayReq("dial", targetPeerID, "", ch.Nonce)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(relayAcceptWait + 3*time.Second))
	if err := WriteJSONFrame(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var resp relayResp
	if err := ReadJSONFrame(conn, &resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if !resp.OK {
		_ = conn.Close()
		if resp.Error == "" {
			resp.Error = "relay dial failed"
		}
		return nil, errors.New(resp.Error)
	}
	return conn, nil
}

// ConnectRelay maintains a persistent registration on relayAddr and routes incoming circuits into handleIncoming.
func (mn *MeshNode) ConnectRelay(ctx context.Context, relayAddr string) {
	relayAddr = strings.TrimSpace(relayAddr)
	if relayAddr == "" {
		return
	}
	rCtx, cancel := context.WithCancel(ctx)
	mn.relayMu.Lock()
	if oldCancel, exists := mn.relayCancels[relayAddr]; exists {
		oldCancel()
	}
	mn.relayCancels[relayAddr] = cancel
	mn.relayMu.Unlock()

	go func() {
		defer cancel()
		backoff := time.Second
		for {
			if rCtx.Err() != nil || mn.panicCtrl.IsActive() {
				return
			}
			err := mn.runRelaySession(rCtx, relayAddr)
			if rCtx.Err() != nil || mn.panicCtrl.IsActive() {
				return
			}
			if err != nil {
				mn.audit.Log(security.AuditEvent{Event: "relay_reconnect", Transport: relayAddr, Err: err.Error()})
			}
			select {
			case <-rCtx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}()
}

// DisconnectAllRelays stops all background relay registration loops.
func (mn *MeshNode) DisconnectAllRelays() {
	mn.relayMu.Lock()
	for addr, cancel := range mn.relayCancels {
		cancel()
		delete(mn.relayCancels, addr)
	}
	mn.relayMu.Unlock()
}

func (mn *MeshNode) runRelaySession(ctx context.Context, relayAddr string) error {
	conn, ch, err := dialRelayTLS(ctx, relayAddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	req, err := mn.signRelayReq("register", "", "", ch.Nonce)
	if err != nil {
		return err
	}
	if err := WriteJSONFrame(conn, req); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var ack relayResp
	if err := ReadJSONFrame(conn, &ack); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Time{})
	if !ack.OK {
		return errors.New(ack.Error)
	}
	mn.audit.Log(security.AuditEvent{Event: "relay_registered", Transport: relayAddr})

	tlsCfg := mn.identity.ServerTLSConfig(false, security.ALPNMesh, security.ALPNPair)
	for {
		var msg relayResp
		if err := ReadJSONFrame(conn, &msg); err != nil {
			return err
		}
		if msg.Op == "incoming" && msg.CircuitID != "" {
			go mn.acceptRelayCircuit(ctx, relayAddr, msg.CircuitID, msg.FromPeerID, tlsCfg)
		}
	}
}

func (mn *MeshNode) acceptRelayCircuit(ctx context.Context, relayAddr, circuitID, fromPeerID string, tlsCfg *tls.Config) {
	if mn.panicCtrl.IsActive() {
		return
	}
	conn, ch, err := dialRelayTLS(ctx, relayAddr)
	if err != nil {
		return
	}
	req, err := mn.signRelayReq("accept", "", circuitID, ch.Nonce)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := WriteJSONFrame(conn, req); err != nil {
		_ = conn.Close()
		return
	}
	var ack relayResp
	if err := ReadJSONFrame(conn, &ack); err != nil || !ack.OK {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	mn.handleIncoming(tls.Server(conn, tlsCfg), "relay:"+fromPeerID)
}

func (mn *MeshNode) dialRawAddr(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if relayAddr, targetPeer, ok := ParseRelayAddr(addr); ok {
		return mn.DialViaRelay(ctx, relayAddr, targetPeer)
	}
	dialer := &net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", addr)
}

type wanInferResp struct {
	Status int    `json:"status"`
	Body   []byte `json:"body,omitempty"`
	Error  string `json:"error,omitempty"`
}

// SendWANInfer sends a request-level inference payload over mTLS (direct or via Relay) to a trusted peer.
// Never logs prompt or response text.
func (mn *MeshNode) SendWANInfer(ctx context.Context, peerID, addr string, rawBody []byte) (int, []byte, error) {
	if mn.panicCtrl.IsActive() {
		return 0, nil, errors.New("panic active")
	}
	if len(rawBody) == 0 || len(rawBody) > maxWANInferBytes {
		return 0, nil, errors.New("wan inference payload size out of bounds")
	}
	raw, err := mn.dialRawAddr(ctx, addr, 10*time.Second)
	if err != nil {
		return 0, nil, err
	}
	conn := tls.Client(raw, mn.identity.ClientTLSConfig(peerID, true, security.ALPNMesh))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	if err := conn.HandshakeContext(ctx); err != nil {
		return 0, nil, err
	}
	if _, err := conn.Write([]byte{StreamWANInfer}); err != nil {
		return 0, nil, err
	}
	var reqHdr [4]byte
	reqHdr[0] = byte(len(rawBody) >> 24)
	reqHdr[1] = byte(len(rawBody) >> 16)
	reqHdr[2] = byte(len(rawBody) >> 8)
	reqHdr[3] = byte(len(rawBody))
	if _, err := conn.Write(reqHdr[:]); err != nil {
		return 0, nil, err
	}
	if _, err := conn.Write(rawBody); err != nil {
		return 0, nil, err
	}
	var resp wanInferResp
	if err := ReadJSONFrame(conn, &resp); err != nil {
		return 0, nil, err
	}
	if resp.Error != "" {
		return resp.Status, resp.Body, errors.New(resp.Error)
	}
	return resp.Status, resp.Body, nil
}

func (mn *MeshNode) serveWANInferStream(conn *tls.Conn, tp config.TrustedPeer) {
	if tp.Role != config.RoleWorker && tp.Role != config.RoleClientOnly {
		return
	}
	g := mn.guardSM.Snapshot()
	if g.State != guard.StateReady && g.State != guard.StateBusy {
		_ = WriteJSONFrame(conn, wanInferResp{Status: 503, Error: "node guard state " + string(g.State)})
		return
	}
	if mn.onWANInfer == nil {
		_ = WriteJSONFrame(conn, wanInferResp{Status: 503, Error: "wan inference handler unavailable"})
		return
	}
	var hdr [4]byte
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	n := int(hdr[0])<<24 | int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n <= 0 || n > maxWANInferBytes {
		_ = WriteJSONFrame(conn, wanInferResp{Status: 400, Error: "payload out of bounds"})
		return
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(io.LimitReader(conn, int64(n)), body); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	mn.audit.Log(security.AuditEvent{
		Event:     "wan_infer",
		Peer:      tp.PeerID,
		Transport: "mtls",
		Dir:       "in",
		Bytes:     int64(n),
	})
	inferCtx, inferCancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer inferCancel()
	status, respBody, err := mn.onWANInfer(inferCtx, body)
	var errStr string
	if err != nil {
		errStr = err.Error()
	}
	if len(respBody) > MaxControlFrameBytes-1024 {
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_ = WriteJSONFrame(conn, wanInferResp{Status: 502, Error: "response exceeds wan frame cap"})
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_ = WriteJSONFrame(conn, wanInferResp{Status: status, Body: respBody, Error: errStr})
}
