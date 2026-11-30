//go:build linux

package telemetry

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func collectMemoryMB() (totalMB, freeMB uint64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 16384, 8192
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseUint(fields[1], 10, 64)
				totalMB = kb / 1024
			}
		} else if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseUint(fields[1], 10, 64)
				freeMB = kb / 1024
			}
		}
	}
	if totalMB == 0 {
		return 16384, 8192
	}
	return totalMB, freeMB
}

func collectPresence() PresenceInfo {
	pi := PresenceInfo{
		OnACPower:  true,
		BatteryPct: -1,
	}
	if supplies, _ := filepath.Glob("/sys/class/power_supply/*"); len(supplies) > 0 {
		hasBat := false
		acOnline := false
		sawAC := false
		for _, s := range supplies {
			typRaw, err := os.ReadFile(filepath.Join(s, "type"))
			if err != nil {
				continue
			}
			typ := strings.TrimSpace(string(typRaw))
			switch typ {
			case "Mains":
				sawAC = true
				if on, err := os.ReadFile(filepath.Join(s, "online")); err == nil && strings.TrimSpace(string(on)) == "1" {
					acOnline = true
				}
			case "Battery":
				hasBat = true
				if capRaw, err := os.ReadFile(filepath.Join(s, "capacity")); err == nil {
					if pct, err := strconv.Atoi(strings.TrimSpace(string(capRaw))); err == nil {
						pi.BatteryPct = pct
					}
				}
			}
		}
		if hasBat {
			pi.HasBattery = true
			if sawAC {
				pi.OnACPower = acOnline
			}
		}
	}

	// Best-effort X11 idle detection (500ms timeout, silent fallback if headless).
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "xprintidle").Output(); err == nil {
		if ms, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil {
			pi.UserIdleSec = ms / 1000
		}
	}
	return pi
}

func collectLinuxMaxTempC() float64 {
	var maxT float64
	patterns := []string{
		"/sys/class/drm/card*/device/hwmon/hwmon*/temp*_input",
		"/sys/class/thermal/thermal_zone*/temp",
	}
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, m := range matches {
			raw, err := os.ReadFile(m)
			if err != nil {
				continue
			}
			milli, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
			if err != nil || milli <= 0 {
				continue
			}
			c := milli / 1000.0
			if c > maxT && c < 150.0 {
				maxT = c
			}
		}
	}
	return maxT
}

func collectNetLinks() []NetLink {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var links []NetLink
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		ln := strings.ToLower(iface.Name)
		if ln == "docker0" || strings.HasPrefix(ln, "veth") || strings.HasPrefix(ln, "br-") || strings.HasPrefix(ln, "virbr") {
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
		kind := "ethernet"
		if drv, err := os.Readlink("/sys/class/net/" + iface.Name + "/device/driver"); err == nil && strings.Contains(drv, "thunderbolt-net") {
			kind = "usb4"
		} else if strings.Contains(ln, "thunderbolt") || strings.HasPrefix(ln, "tbn") {
			kind = "usb4"
		} else if strings.Contains(ln, "wlan") || strings.HasPrefix(ln, "wl") {
			kind = "wifi"
		} else if strings.Contains(ln, "tailscale") || strings.HasPrefix(ln, "zt") || strings.HasPrefix(ln, "wg") {
			kind = "vpn"
		}
		speed := 0
		if spRaw, err := os.ReadFile("/sys/class/net/" + iface.Name + "/speed"); err == nil {
			if s, err := strconv.Atoi(strings.TrimSpace(string(spRaw))); err == nil && s > 0 {
				speed = s
			}
		}
		links = append(links, NetLink{
			Name:          iface.Name,
			Description:   iface.Name,
			Kind:          kind,
			Addrs:         ips,
			LinkSpeedMbps: speed,
		})
	}
	return links
}
