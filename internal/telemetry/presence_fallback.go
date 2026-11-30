//go:build !windows && !linux && !darwin

package telemetry

func collectMemoryMB() (totalMB, freeMB uint64) { return 16384, 8192 }
func collectPresence() PresenceInfo           { return PresenceInfo{OnACPower: true, BatteryPct: -1} }
func collectNetLinks() []NetLink              { return nil }
