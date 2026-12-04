package clientcore

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
)

func (c *Client) executePluginJob(ctx context.Context, trust *hostops.Trust, lease *pluginjobv1.PluginLease) *pluginjobv1.ReportPluginJobRequest {
	result := &pluginjobv1.ReportPluginJobRequest{
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, Error: pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED,
	}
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
	task, known := pluginjob.ByGrant(lease.GetGrant())
	if !known {
		result.Error = pluginjobv1.JobError_JOB_ERROR_TASK_UNSUPPORTED
		return result
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	manifest := c.hostManifest
	if manifest == nil {
		return result
	}
	changes, watchErr := credentials.WatchLocalFiles(runCtx, manifest.ManifestPath,
		hostops.TrustPath(manifest), manifest.HostPolicyFile, pluginprobe.PolicyPath(manifest))
	if !approved() {
		return result
	}

	// File events cover changes and atomic replacement. A periodic full
	// check also covers lost events and changes outside the watched directory.
	interval := time.Second
	if watchErr != nil {
		interval = 200 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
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
		case _, ok := <-changes:
			if !ok {
				changes = nil
				ticker.Reset(200 * time.Millisecond)
			}
		case <-ticker.C:
		case probe := <-finished:
			if !approved() {
				return result
			}
			if ctx.Err() != nil {
				return pluginJobContextResult(result, ctx.Err())
			}
			if probe.err != nil {
				result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
				result.Error = pluginjobv1.JobError_JOB_ERROR_PROBE_FAILED
				return result
			}
			if !task.SetWireResult(result, probe.value, lease.Grant.TaskRef != nil) {
				result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
				result.Error = pluginjobv1.JobError_JOB_ERROR_INVALID_RESULT
				return result
			}
			result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED
			result.Error = pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED
			return result
		}
		if !approved() {
			cancel()
			<-finished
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
	result.Error = pluginjobv1.JobError_JOB_ERROR_CANCELLED
	if errors.Is(err, context.DeadlineExceeded) {
		result.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED
		result.Error = pluginjobv1.JobError_JOB_ERROR_DEADLINE_EXCEEDED
	}
	return result
}
