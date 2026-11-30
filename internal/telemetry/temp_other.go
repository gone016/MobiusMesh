//go:build !linux

package telemetry

func collectSystemTempC() float64 {
	return 0
}
