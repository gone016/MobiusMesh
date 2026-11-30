package telemetry

import (
	"testing"
)

func TestAdvertisedAddrs(t *testing.T) {
	links := []NetLink{
		{Name: "Wi-Fi", Kind: "wifi", Addrs: []string{"192.168.1.20"}},
		{Name: "Ethernet", Kind: "ethernet", Addrs: []string{"192.168.1.10"}},
		{Name: "USB4", Kind: "usb4", Addrs: []string{"169.254.10.2"}},
	}
	got := AdvertisedAddrs("0.0.0.0:45123", links)
	if len(got) != 3 || got[0] != "169.254.10.2:45123" || got[1] != "192.168.1.10:45123" || got[2] != "192.168.1.20:45123" {
		t.Fatalf("unexpected advertised order: %v", got)
	}
	explicit := AdvertisedAddrs("127.0.0.1:9999", links)
	if len(explicit) != 1 || explicit[0] != "127.0.0.1:9999" {
		t.Fatalf("explicit addr mutated: %v", explicit)
	}
}
