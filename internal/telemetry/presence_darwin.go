//go:build darwin

package telemetry

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reBattPct  = regexp.MustCompile(`(\d+)%`)
	reHIDIdle  = regexp.MustCompile(`"HIDIdleTime"\s*=\s*(\d+)`)
)

func collectMemoryMB() (totalMB, freeMB uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "sysctl", "-n", "hw.memsize").Output(); err == nil {
		if bytes, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil {
			totalMB = bytes / (1024 * 1024)
			freeMB = uint64(float64(totalMB) * 0.65)
			return totalMB, freeMB
		}
	}
	return 16384, 8192
}

func collectPresence() PresenceInfo {
	pi := PresenceInfo{
		OnACPower:  true,
		BatteryPct: -1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "pmset", "-g", "batt").Output(); err == nil {
		s := string(out)
		if strings.Contains(s, "InternalBattery") {
			pi.HasBattery = true
			pi.OnACPower = strings.Contains(s, "AC Power")
			if m := reBattPct.FindStringSubmatch(s); len(m) == 2 {
				if pct, err := strconv.Atoi(m[1]); err == nil {
					pi.BatteryPct = pct
				}
			}
		}
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel2()
	if out, err := exec.CommandContext(ctx2, "ioreg", "-c", "IOHIDSystem").Output(); err == nil {
		if m := reHIDIdle.FindStringSubmatch(string(out)); len(m) == 2 {
			if ns, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				pi.UserIdleSec = ns / 1_000_000_000
			}
		}
	}
	return pi
}

func collectNetLinks() []NetLink {
	tbIfaces := detectDarwinThunderboltBridges()
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var links []NetLink
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ips []string
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() {
				ips = append(ips, ipNet.IP.String())
			}
		}
		if len(ips) == 0 {
			continue
		}
		ln := strings.ToLower(iface.Name)
		kind := "ethernet"
		if tbIfaces[iface.Name] || ln == "bridge0" {
			kind = "usb4"
		} else if ln == "en0" {
			kind = "wifi"
		} else if strings.HasPrefix(ln, "utun") {
			kind = "vpn"
		}
		links = append(links, NetLink{
			Name:        iface.Name,
			Description: iface.Name,
			Kind:        kind,
			Addrs:       ips,
		})
	}
	return links
}

func detectDarwinThunderboltBridges() map[string]bool {
	outMap := make(map[string]bool)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "networksetup", "-listallhardwareports").Output()
	if err != nil {
		return outMap
	}
	isTB := false
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			isTB = strings.Contains(strings.ToLower(line), "thunderbolt")
		} else if isTB && strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev != "" {
				outMap[dev] = true
			}
			isTB = false
		}
	}
	return outMap
}
