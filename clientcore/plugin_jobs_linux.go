package clientcore

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (c *Client) executePluginJob(ctx context.Context, trust *hostops.Trust, lease *pluginjobv1.PluginLease) *pluginjobv1.ReportPluginJobRequest {
	result := &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED}
	approved := func() bool {
		current, err := pluginprobe.HostTrust(c.hostManifest)
		if err != nil || !reflect.DeepEqual(current, trust) {
			return false
		}
		policy, err := pluginprobe.ReadLocalPolicy(c.hostManifest, current)
		if err != nil {
			return false
		}
		for _, grant := range policy.Grants {
			if grant.Matches(lease.Grant) {
				return true
			}
		}
		return false
	}
	if !approved() {
		return result
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	finished := make(chan cpuProbeResult, 1)
	go func() {
		counters, err := pluginprobe.RunCPU(runCtx, c.hostManifest)
		finished <- cpuProbeResult{counters, err}
	}()
	for {
		select {
		case <-ctx.Done():
			cancel()
			<-finished
			return pluginJobContextResult(result, ctx.Err())
		case <-ticker.C:
			if !approved() {
				cancel()
				<-finished
				return result
			}
		case sample := <-finished:
			if !approved() {
				return result
			}
			if ctx.Err() != nil {
				return pluginJobContextResult(result, ctx.Err())
			}
			if sample.err != nil {
				result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
				return result
			}
			result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED
			result.Result = &pluginjobv1.ReportPluginJobRequest_CpuStealSample{
				CpuStealSample: &pluginjobv1.CpuStealSampleResult{
					ObservedAt: timestamppb.Now(), TotalTicks: sample.counters.Total, StealTicks: sample.counters.Steal,
				},
			}
			return result
		}
	}
}

type cpuProbeResult struct {
	counters pluginprobe.CPUCounters
	err      error
}

func pluginJobContextResult(result *pluginjobv1.ReportPluginJobRequest, err error) *pluginjobv1.ReportPluginJobRequest {
	result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED
	if errors.Is(err, context.DeadlineExceeded) {
		result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED
	}
	return result
}
