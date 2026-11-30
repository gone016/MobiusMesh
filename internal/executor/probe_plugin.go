package executor

import (
	"context"
	"fmt"
	"time"

	"github.com/mobiusmesh/mobiusmesh/internal/telemetry"
)

// BenchmarkProbeExecutor is a safe built-in compute micro-probe plugin (zero shell execution)
// demonstrating the extensible Executor contract for future media/render/sandbox plugins.
type BenchmarkProbeExecutor struct{}

func NewBenchmarkProbeExecutor() *BenchmarkProbeExecutor { return &BenchmarkProbeExecutor{} }

func (b *BenchmarkProbeExecutor) Kind() string { return "exec-probe" }
func (b *BenchmarkProbeExecutor) Description() string {
	return "Safe built-in compute micro-probe (validates extensible Executor plugin lifecycle)"
}
func (b *BenchmarkProbeExecutor) Capabilities(hw telemetry.HardwareProfile) []string {
	return []string{"cpu-flops-probe", fmt.Sprintf("cores:%d", hw.CPUCores)}
}
func (b *BenchmarkProbeExecutor) Prepare(ctx context.Context, spec TaskSpec) error { return nil }
func (b *BenchmarkProbeExecutor) Run(ctx context.Context, spec TaskSpec, events chan<- TaskEvent) error {
	start := time.Now()
	acc := uint64(0)
	for i := uint64(0); i < 5_000_000; i++ {
		acc += i * 31
	}
	if events != nil {
		events <- TaskEvent{
			TaskID:  spec.ID,
			Status:  "running",
			Message: fmt.Sprintf("probe_ok acc=%d dur=%s", acc&0xff, time.Since(start)),
		}
	}
	return nil
}
func (b *BenchmarkProbeExecutor) Drain(ctx context.Context, taskID string, grace time.Duration) error {
	return nil
}
func (b *BenchmarkProbeExecutor) Kill(taskID string) error    { return nil }
func (b *BenchmarkProbeExecutor) Cleanup(taskID string) error { return nil }
