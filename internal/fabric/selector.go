package fabric

import (
	"sort"
	"strings"
	"sync"
)

type LinkMetric struct {
	Addr          string  `json:"addr"`
	Kind          string  `json:"kind"` // "usb4" | "lan" | "vpn" | "wan"
	RTTMs         float64 `json:"rtt_ms"`
	BandwidthMbps float64 `json:"bandwidth_mbps"`
	Score         float64 `json:"score"`
}

type LinkSelector struct {
	mu       sync.RWMutex
	metrics  map[string][]LinkMetric // peerID -> ranked metrics
	pinned   map[string]string       // peerID -> pinned addr
}

func NewLinkSelector() *LinkSelector {
	return &LinkSelector{
		metrics: make(map[string][]LinkMetric),
		pinned:  make(map[string]string),
	}
}

func (ls *LinkSelector) PinAddress(peerID, addr string) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if addr == "" {
		delete(ls.pinned, peerID)
		return
	}
	ls.pinned[peerID] = addr
}

func (ls *LinkSelector) RecordMetric(peerID string, m LinkMetric) {
	m.Score = scoreLink(m)
	ls.mu.Lock()
	defer ls.mu.Unlock()
	list := ls.metrics[peerID]
	replaced := false
	for i := range list {
		if list[i].Addr == m.Addr {
			list[i] = m
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, m)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Score > list[j].Score
	})
	ls.metrics[peerID] = list
}

func (ls *LinkSelector) Best(peerID string, fallbackAddrs []string) (LinkMetric, bool) {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	if pin, ok := ls.pinned[peerID]; ok && pin != "" {
		for _, m := range ls.metrics[peerID] {
			if m.Addr == pin {
				return m, true
			}
		}
		return LinkMetric{Addr: pin, Kind: inferKind(pin), RTTMs: 1.0, BandwidthMbps: 1000}, true
	}
	if list := ls.metrics[peerID]; len(list) > 0 {
		return list[0], true
	}
	if len(fallbackAddrs) > 0 {
		a := fallbackAddrs[0]
		return LinkMetric{Addr: a, Kind: inferKind(a), RTTMs: 1.5, BandwidthMbps: 1000}, true
	}
	return LinkMetric{}, false
}

func (ls *LinkSelector) AllForPeer(peerID string) []LinkMetric {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	return append([]LinkMetric(nil), ls.metrics[peerID]...)
}

func scoreLink(m LinkMetric) float64 {
	kindBonus := 0.0
	switch m.Kind {
	case "usb4":
		kindBonus = 500.0
	case "lan":
		kindBonus = 200.0
	case "vpn":
		kindBonus = 50.0
	}
	rtt := m.RTTMs
	if rtt < 0.1 {
		rtt = 0.1
	}
	return kindBonus + m.BandwidthMbps - rtt*10.0
}

func inferKind(addr string) string {
	if strings.HasPrefix(addr, "169.254.") {
		return "usb4"
	}
	if strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "192.168.") || strings.HasPrefix(addr, "10.") {
		return "lan"
	}
	return "wan"
}
