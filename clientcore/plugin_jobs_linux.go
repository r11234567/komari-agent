package clientcore

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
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
	task, known := pluginjob.ByID(lease.GetGrant().GetTask())
	if !known || !approved() {
		return result
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	finished := make(chan sandboxResult, 1)
	go func() {
		value, err := pluginprobe.RunTask(runCtx, c.hostManifest, lease)
		finished <- sandboxResult{value, err}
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
		case probe := <-finished:
			if !approved() {
				return result
			}
			if ctx.Err() != nil {
				return pluginJobContextResult(result, ctx.Err())
			}
			if probe.err != nil || !task.SetResult(result, probe.value) {
				result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
				return result
			}
			result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED
			return result
		}
	}
}

type sandboxResult struct {
	value proto.Message
	err   error
}

func pluginJobContextResult(result *pluginjobv1.ReportPluginJobRequest, err error) *pluginjobv1.ReportPluginJobRequest {
	result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED
	if errors.Is(err, context.DeadlineExceeded) {
		result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED
	}
	return result
}
