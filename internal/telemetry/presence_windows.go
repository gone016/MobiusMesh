//go:build windows

package telemetry

import (
	"net"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32  = syscall.NewLazyDLL("shell32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procSHQueryUserNotificationState = shell32.NewProc("SHQueryUserNotificationState")
	procGetLastInputInfo             = user32.NewProc("GetLastInputInfo")
	procGetForegroundWindow          = user32.NewProc("GetForegroundWindow")
	procGetWindowRect                = user32.NewProc("GetWindowRect")
	procGetClassNameW                = user32.NewProc("GetClassNameW")
	procMonitorFromWindow            = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW              = user32.NewProc("GetMonitorInfoW")
	procGetSystemPowerStatus         = kernel32.NewProc("GetSystemPowerStatus")
	procGetTickCount64               = kernel32.NewProc("GetTickCount64")
	procGlobalMemoryStatusEx         = kernel32.NewProc("GlobalMemoryStatusEx")
)

type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	Reserved1           byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

type rect struct {
	Left, Top, Right, Bottom int32
}

type monitorInfo struct {
	cbSize    uint32
	rcMonitor rect
	rcWork    rect
	dwFlags   uint32
}

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func collectMemoryMB() (totalMB, freeMB uint64) {
	var ms memoryStatusEx
	ms.dwLength = uint32(unsafe.Sizeof(ms))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r1 != 0 {
		return ms.ullTotalPhys / (1024 * 1024), ms.ullAvailPhys / (1024 * 1024)
	}
	return 0, 0
}

func collectPresence() PresenceInfo {
	pi := PresenceInfo{
		OnACPower:  true,
		BatteryPct: -1,
	}

	var sps systemPowerStatus
	if r1, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&sps))); r1 != 0 {
		pi.HasBattery = (sps.BatteryFlag & 128) == 0 && sps.BatteryFlag != 255
		pi.OnACPower = sps.ACLineStatus == 1 || !pi.HasBattery
		if sps.BatteryLifePercent <= 100 {
			pi.BatteryPct = int(sps.BatteryLifePercent)
		}
	}

	var lii lastInputInfo
	lii.cbSize = uint32(unsafe.Sizeof(lii))
	if r1, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii))); r1 != 0 {
		tc, _, _ := procGetTickCount64.Call()
		now32 := uint32(tc)
		pi.UserIdleSec = uint64(now32-lii.dwTime) / 1000
	}

	var qns uint32
	if r1, _, _ := procSHQueryUserNotificationState.Call(uintptr(unsafe.Pointer(&qns))); int32(r1) >= 0 {
		// 3 = QUNS_RUNNING_D3D_FULL_SCREEN
		if qns == 3 {
			pi.Fullscreen3D = true
		}
	}
	if !pi.Fullscreen3D {
		pi.Fullscreen3D = isForegroundBorderlessFullscreen()
	}
	return pi
}

func isForegroundBorderlessFullscreen() bool {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return false
	}
	var clsBuf [128]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&clsBuf[0])), uintptr(len(clsBuf)))
	if n > 0 {
		cls := windows.UTF16ToString(clsBuf[:n])
		if cls == "Progman" || cls == "WorkerW" || cls == "Shell_TrayWnd" {
			return false
		}
	}
	var wr rect
	if r1, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr))); r1 == 0 {
		return false
	}
	const monitorDefaultToNearest = 2
	hmon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest)
	if hmon == 0 {
		return false
	}
	var mi monitorInfo
	mi.cbSize = uint32(unsafe.Sizeof(mi))
	if r1, _, _ := procGetMonitorInfoW.Call(hmon, uintptr(unsafe.Pointer(&mi))); r1 == 0 {
		return false
	}
	return wr.Left <= mi.rcMonitor.Left &&
		wr.Top <= mi.rcMonitor.Top &&
		wr.Right >= mi.rcMonitor.Right &&
		wr.Bottom >= mi.rcMonitor.Bottom
}

func collectNetLinks() []NetLink {
	var size uint32 = 16 * 1024
	buf := make([]byte, size)
	flags := uint32(windows.GAA_FLAG_INCLUDE_PREFIX)
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	if err == windows.ERROR_BUFFER_OVERFLOW {
		buf = make([]byte, size)
		err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	}
	if err != nil {
		return nil
	}

	var links []NetLink
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp {
			continue
		}
		if aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		friendly := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		lowerDesc := strings.ToLower(desc + " " + friendly)
		if strings.Contains(lowerDesc, "vethernet") ||
			strings.Contains(lowerDesc, "wsl") ||
			strings.Contains(lowerDesc, "hyper-v") ||
			strings.Contains(lowerDesc, "meta tunnel") ||
			strings.Contains(lowerDesc, "clash") ||
			strings.Contains(lowerDesc, "mihomo") ||
			strings.Contains(lowerDesc, "sing-box") ||
			strings.Contains(lowerDesc, "wintun") {
			continue
		}

		kind := classifyAdapter(aa.IfType, lowerDesc)
		var addrs []string
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			sa, saErr := ua.Address.Sockaddr.Sockaddr()
			if saErr != nil {
				continue
			}
			switch v := sa.(type) {
			case *syscall.SockaddrInet4:
				ip := net.IP(v.Addr[:]).String()
				if !strings.HasPrefix(ip, "127.") && !strings.HasPrefix(ip, "198.18.") {
					addrs = append(addrs, ip)
				}
			case *syscall.SockaddrInet6:
				ip := net.IP(v.Addr[:])
				if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					addrs = append(addrs, ip.String())
				}
			}
		}
		if len(addrs) == 0 {
			continue
		}
		speedMbps := int(aa.TransmitLinkSpeed / 1_000_000)
		links = append(links, NetLink{
			Name:          friendly,
			Description:   desc,
			Kind:          kind,
			Addrs:         addrs,
			LinkSpeedMbps: speedMbps,
		})
	}
	return links
}

func classifyAdapter(ifType uint32, lowerDesc string) string {
	if strings.Contains(lowerDesc, "usb4") || strings.Contains(lowerDesc, "thunderbolt") {
		return "usb4"
	}
	if strings.Contains(lowerDesc, "vmware") || strings.Contains(lowerDesc, "vmnet") || strings.Contains(lowerDesc, "virtualbox") {
		return "vmnet"
	}
	if strings.Contains(lowerDesc, "tailscale") || strings.Contains(lowerDesc, "zerotier") || strings.Contains(lowerDesc, "wireguard") {
		return "vpn"
	}
	if ifType == 71 || strings.Contains(lowerDesc, "wi-fi") || strings.Contains(lowerDesc, "wireless") {
		return "wifi"
	}
	if ifType == windows.IF_TYPE_ETHERNET_CSMACD {
		return "ethernet"
	}
	return "other"
}
