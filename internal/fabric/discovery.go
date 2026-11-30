package fabric

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"
)

const discoveryGroupAddr = "239.255.77.88:41888"

// MinimalBeacon leaks ZERO hostname, OS, GPU, or software version.
type MinimalBeacon struct {
	P    int    `json:"p"`
	M    string `json:"m"` // "lan"
	I    string `json:"i"` // 16-hex random nonce per session
	Port int    `json:"port"`
}

type DiscoveredNode struct {
	Nonce    string    `json:"nonce"`
	Addr     string    `json:"addr"`
	LastSeen time.Time `json:"last_seen"`
}

type DiscoveryService struct {
	mu       sync.Mutex
	enabled  bool
	meshPort int
	nonce    string
	conn     *net.UDPConn
	stopCh   chan struct{}
	found    map[string]DiscoveredNode
}

func NewDiscoveryService(meshPort int) *DiscoveryService {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &DiscoveryService{
		meshPort: meshPort,
		nonce:    hex.EncodeToString(b[:]),
		found:    make(map[string]DiscoveredNode),
	}
}

func (ds *DiscoveryService) SetEnabled(enabled bool) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if enabled == ds.enabled {
		return nil
	}
	if !enabled {
		ds.stopLocked()
		ds.enabled = false
		return nil
	}
	return ds.startLocked()
}

func (ds *DiscoveryService) startLocked() error {
	gaddr, err := net.ResolveUDPAddr("udp4", discoveryGroupAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenMulticastUDP("udp4", nil, gaddr)
	if err != nil {
		// Fallback to non-multicast UDP if OS blocks multicast
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return err
		}
	}
	ds.conn = conn
	ds.stopCh = make(chan struct{})
	ds.enabled = true

	go ds.recvLoop(conn, ds.stopCh)
	go ds.sendLoop(gaddr, ds.stopCh)
	return nil
}

func (ds *DiscoveryService) stopLocked() {
	if ds.stopCh != nil {
		close(ds.stopCh)
		ds.stopCh = nil
	}
	if ds.conn != nil {
		_ = ds.conn.Close()
		ds.conn = nil
	}
}

func (ds *DiscoveryService) sendLoop(gaddr *net.UDPAddr, stop chan struct{}) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	sendOnce := func() {
		ds.mu.Lock()
		c := ds.conn
		port := ds.meshPort
		nonce := ds.nonce
		ds.mu.Unlock()
		if c == nil || port <= 0 {
			return
		}
		b, _ := json.Marshal(MinimalBeacon{P: 1, M: "lan", I: nonce, Port: port})
		_, _ = c.WriteToUDP(b, gaddr)
	}
	sendOnce()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			sendOnce()
		}
	}
}

func (ds *DiscoveryService) recvLoop(conn *net.UDPConn, stop chan struct{}) {
	buf := make([]byte, 512)
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		var b MinimalBeacon
		if json.Unmarshal(buf[:n], &b) != nil || b.P != 1 || b.Port <= 0 || b.Port > 65535 || b.I == "" || b.I == ds.nonce {
			continue
		}
		addr := fmt.Sprintf("%s:%d", src.IP.String(), b.Port)
		ds.mu.Lock()
		if len(ds.found) >= 512 {
			now := time.Now().UTC()
			for k, v := range ds.found {
				if now.Sub(v.LastSeen) > 30*time.Second {
					delete(ds.found, k)
				}
			}
		}
		if len(ds.found) < 512 {
			ds.found[b.I] = DiscoveredNode{
				Nonce:    b.I,
				Addr:     addr,
				LastSeen: time.Now().UTC(),
			}
		}
		ds.mu.Unlock()
	}
}

func (ds *DiscoveryService) List() []DiscoveredNode {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	now := time.Now().UTC()
	out := make([]DiscoveredNode, 0, len(ds.found))
	for k, v := range ds.found {
		if now.Sub(v.LastSeen) > 30*time.Second {
			delete(ds.found, k)
			continue
		}
		out = append(out, v)
	}
	return out
}

func (ds *DiscoveryService) IsEnabled() bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.enabled
}
