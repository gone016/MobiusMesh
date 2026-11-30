package fabric

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/security"
)

type RPCTunnel struct {
	LocalAddr  string
	PeerID     string
	RemotePort int
	ln         net.Listener
	closeOnce  sync.Once
	onClose    func()
	connsMu    sync.Mutex
	conns      map[net.Conn]struct{}
}

func (rt *RPCTunnel) Close() {
	rt.closeOnce.Do(func() {
		if rt.ln != nil {
			_ = rt.ln.Close()
		}
		rt.connsMu.Lock()
		for c := range rt.conns {
			_ = c.Close()
		}
		rt.conns = nil
		rt.connsMu.Unlock()
		if rt.onClose != nil {
			rt.onClose()
		}
	})
}

func (rt *RPCTunnel) trackConn(c net.Conn, add bool) {
	rt.connsMu.Lock()
	defer rt.connsMu.Unlock()
	if rt.conns == nil {
		if !add {
			return
		}
		rt.conns = make(map[net.Conn]struct{})
	}
	if add {
		rt.conns[c] = struct{}{}
	} else {
		delete(rt.conns, c)
	}
}

// OpenRPCTunnel binds an explicit 127.0.0.1 ephemeral port and bridges every accepted
// local connection 1:1 to a dedicated mTLS 1.3 StreamRPCTunnel on the target worker.
func (mn *MeshNode) OpenRPCTunnel(peerID, peerAddr string, remoteRPCPort int) (*RPCTunnel, error) {
	if mn.panicCtrl.IsActive() {
		return nil, fmt.Errorf("node in panic quarantine")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	rt := &RPCTunnel{
		LocalAddr:  ln.Addr().String(),
		PeerID:     peerID,
		RemotePort: remoteRPCPort,
		ln:         ln,
		conns:      make(map[net.Conn]struct{}),
	}
	rt.onClose = func() {
		mn.tunnelsMu.Lock()
		list := mn.tunnels[peerID]
		for i, item := range list {
			if item == rt {
				mn.tunnels[peerID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		mn.tunnelsMu.Unlock()
	}

	mn.tunnelsMu.Lock()
	mn.tunnels[peerID] = append(mn.tunnels[peerID], rt)
	mn.tunnelsMu.Unlock()

	go func() {
		for {
			localConn, err := ln.Accept()
			if err != nil {
				return
			}
			rt.trackConn(localConn, true)
			go mn.bridgeRPCConn(rt, localConn, peerID, peerAddr, remoteRPCPort)
		}
	}()
	return rt, nil
}

func (mn *MeshNode) bridgeRPCConn(rt *RPCTunnel, localConn net.Conn, peerID, peerAddr string, remotePort int) {
	defer func() {
		rt.trackConn(localConn, false)
		_ = localConn.Close()
	}()

	if tcp, ok := localConn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    mn.identity.ClientTLSConfig(peerID, true, security.ALPNMesh),
	}
	rawTLS, err := dialer.Dial("tcp", peerAddr)
	if err != nil {
		return
	}
	remoteTLS := rawTLS.(*tls.Conn)
	defer remoteTLS.Close()
	if tcp, ok := remoteTLS.NetConn().(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	// Send StreamRPCTunnel header + target loopback port
	var hdr [3]byte
	hdr[0] = StreamRPCTunnel
	hdr[1] = byte(remotePort >> 8)
	hdr[2] = byte(remotePort & 0xff)
	if _, err := remoteTLS.Write(hdr[:]); err != nil {
		return
	}

	// Bidirectional copy; closing both sides when either direction completes prevents goroutine hang.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(remoteTLS, localConn, buf)
		_ = remoteTLS.Close()
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(localConn, remoteTLS, buf)
		_ = localConn.Close()
	}()
	wg.Wait()
}
