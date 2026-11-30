package telemetry

import (
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type GPUInfo struct {
	Index       int     `json:"index"`
	Vendor      string  `json:"vendor"`
	Name        string  `json:"name"`
	Backend     string  `json:"backend"` // "cuda" | "vulkan" | "metal" | "cpu"
	VRAMTotalMB uint64  `json:"vram_total_mb"`
	VRAMFreeMB  uint64  `json:"vram_free_mb"`
	TempC       float64 `json:"temp_c"`
	PowerW      float64 `json:"power_w"`
	UtilPct     float64 `json:"util_pct"`
}

type NetLink struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Kind          string   `json:"kind"` // "usb4" | "ethernet" | "wifi" | "vpn" | "other"
	Addrs         []string `json:"addrs"`
	LinkSpeedMbps int      `json:"link_speed_mbps"`
}

type HardwareProfile struct {
	NodeID        string    `json:"node_id"`
	NodeName      string    `json:"node_name"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	CPUCores      int       `json:"cpu_cores"`
	RAMTotalMB    uint64    `json:"ram_total_mb"`
	RAMFreeMB     uint64    `json:"ram_free_mb"`
	GPUs          []GPUInfo `json:"gpus"`
	OnACPower     bool      `json:"on_ac_power"`
	HasBattery    bool      `json:"has_battery"`
	BatteryPct    int       `json:"battery_pct"`
	UserIdleSec   uint64    `json:"user_idle_sec"`
	Fullscreen3D  bool      `json:"fullscreen_3d"`
	Interfaces    []NetLink `json:"interfaces"`
	SystemTempC   float64   `json:"system_temp_c"`
	LlamaBuildTag string    `json:"llama_build_tag"`
}

type PresenceInfo struct {
	OnACPower    bool
	HasBattery   bool
	BatteryPct   int
	UserIdleSec  uint64
	Fullscreen3D bool
}

type Probe struct {
	mu           sync.Mutex
	cachedGPUs   []GPUInfo
	gpuCachedAt  time.Time
	gpuCacheTTL  time.Duration
}

func NewProbe() *Probe {
	return &Probe{gpuCacheTTL: 3 * time.Second}
}

func (p *Probe) Collect(ctx context.Context, nodeID, nodeName, llamaTag string) HardwareProfile {
	gpus := p.collectGPUs(ctx)
	pres := collectPresence()
	links := collectNetLinks()
	ramTotal, ramFree := collectMemoryMB()

	return HardwareProfile{
		NodeID:        nodeID,
		NodeName:      nodeName,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		CPUCores:      runtime.NumCPU(),
		RAMTotalMB:    ramTotal,
		RAMFreeMB:     ramFree,
		GPUs:          gpus,
		OnACPower:     pres.OnACPower,
		HasBattery:    pres.HasBattery,
		BatteryPct:    pres.BatteryPct,
		UserIdleSec:   pres.UserIdleSec,
		Fullscreen3D:  pres.Fullscreen3D,
		Interfaces:    links,
		SystemTempC:   collectSystemTempC(),
		LlamaBuildTag: llamaTag,
	}
}

func (p *Probe) collectGPUs(ctx context.Context) []GPUInfo {
	p.mu.Lock()
	if time.Since(p.gpuCachedAt) < p.gpuCacheTTL && p.cachedGPUs != nil {
		out := append([]GPUInfo(nil), p.cachedGPUs...)
		p.mu.Unlock()
		return out
	}
	p.mu.Unlock()

	gpus := queryNvidiaSMI(ctx)
	if len(gpus) == 0 && runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		totalMB, _ := collectMemoryMB()
		if totalMB > 0 {
			gpus = []GPUInfo{{
				Index:       0,
				Vendor:      "Apple",
				Name:        "Apple Silicon Unified GPU",
				Backend:     "metal",
				VRAMTotalMB: uint64(float64(totalMB) * 0.75),
				VRAMFreeMB:  uint64(float64(totalMB) * 0.65),
			}}
		}
	} else if len(gpus) == 0 && runtime.GOOS == "linux" {
		if _, err := os.Stat("/dev/dri/renderD128"); err == nil {
			totalMB, freeMB := collectMemoryMB()
			gpus = []GPUInfo{{
				Index:       0,
				Vendor:      "DRI",
				Name:        "Linux Vulkan/DRI GPU",
				Backend:     "vulkan",
				VRAMTotalMB: totalMB / 2,
				VRAMFreeMB:  freeMB / 2,
			}}
		}
	}

	p.mu.Lock()
	p.cachedGPUs = gpus
	p.gpuCachedAt = time.Now()
	p.mu.Unlock()
	return append([]GPUInfo(nil), gpus...)
}

func queryNvidiaSMI(parent context.Context) []GPUInfo {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nvidia-smi",
		"--query-gpu=index,name,memory.total,memory.free,temperature.gpu,power.draw,utilization.gpu",
		"--format=csv,noheader,nounits",
	)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var list []GPUInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 7 {
			continue
		}
		idx, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
		name := strings.TrimSpace(parts[1])
		total, _ := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64)
		free, _ := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
		temp, _ := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64)
		power, _ := strconv.ParseFloat(strings.TrimSpace(parts[5]), 64)
		util, _ := strconv.ParseFloat(strings.TrimSpace(parts[6]), 64)
		list = append(list, GPUInfo{
			Index:       idx,
			Vendor:      "NVIDIA",
			Name:        name,
			Backend:     "cuda",
			VRAMTotalMB: total,
			VRAMFreeMB:  free,
			TempC:       temp,
			PowerW:      power,
			UtilPct:     util,
		})
	}
	return list
}

func (hp HardwareProfile) BestBackend() string {
	for _, g := range hp.GPUs {
		if g.Backend != "" {
			return g.Backend
		}
	}
	return "cpu"
}

func (hp HardwareProfile) MaxTempC() float64 {
	var maxT float64
	for _, g := range hp.GPUs {
		if g.TempC > maxT {
			maxT = g.TempC
		}
	}
	if hp.SystemTempC > maxT {
		maxT = hp.SystemTempC
	}
	return maxT
}

func (hp HardwareProfile) TotalVRAMFreeMB() uint64 {
	var sum uint64
	for _, g := range hp.GPUs {
		sum += g.VRAMFreeMB
	}
	if sum == 0 {
		// CPU fallback exposes capped system RAM
		return hp.RAMFreeMB / 2
	}
	return sum
}

func (hp HardwareProfile) TotalVRAMTotalMB() uint64 {
	var sum uint64
	for _, g := range hp.GPUs {
		sum += g.VRAMTotalMB
	}
	if sum == 0 {
		return hp.RAMTotalMB / 2
	}
	return sum
}

// AdvertisedAddrs expands a wildcard listen address (e.g. 0.0.0.0:42100) into prioritized routable IP:Port endpoints.
func AdvertisedAddrs(listenAddr string, links []NetLink) []string {
	if listenAddr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return []string{listenAddr}
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return []string{listenAddr}
	}
	prio := func(kind string) int {
		switch kind {
		case "usb4":
			return 0
		case "ethernet":
			return 1
		case "wifi":
			return 2
		case "vpn":
			return 3
		case "vmnet":
			return 5
		default:
			return 4
		}
	}
	sorted := append([]NetLink(nil), links...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return prio(sorted[i].Kind) < prio(sorted[j].Kind)
	})
	seen := make(map[string]struct{})
	var out []string
	for _, l := range sorted {
		for _, a := range l.Addrs {
			ip := net.ParseIP(a)
			if ip == nil || ip.To4() == nil {
				continue
			}
			ep := net.JoinHostPort(a, port)
			if _, ok := seen[ep]; !ok {
				seen[ep] = struct{}{}
				out = append(out, ep)
			}
		}
	}
	if len(out) == 0 {
		return []string{listenAddr}
	}
	return out
}
