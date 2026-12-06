package clientcore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

func watchPluginCapabilities(ctx context.Context, manifest *hostops.Manifest, fallbackManifestPath string) <-chan struct{} {
	if os.Geteuid() != 0 {
		return nil
	}
	var paths []string
	if manifest != nil {
		paths = pluginprobe.CapabilityPaths(manifest)
	} else if fallbackManifestPath != "" {
		paths = []string{fallbackManifestPath}
	} else {
		return nil
	}
	changes, err := credentials.WatchLocalFiles(ctx, paths...)
	if err != nil {
		return nil // the panel still rotates idle streams on its regular cadence
	}
	return changes
}

func (c *Client) executePluginJob(ctx context.Context, trust *hostops.Trust, lease *pluginjobv1.PluginLease) *pluginjobv1.ReportPluginJobRequest {
	result := &pluginjobv1.ReportPluginJobRequest{
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, Error: pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED,
	}
	manifest := c.currentHostManifest()
	if manifest == nil {
		return result
	}
	approved := func() bool {
		currentManifest, err := hostops.ReadManifest(manifest.ManifestPath)
		if err != nil || *currentManifest != *manifest {
			return false
		}
		current, err := pluginprobe.HostTrust(currentManifest)
		if err != nil || !reflect.DeepEqual(current, trust) {
			return false
		}
		policy, err := pluginprobe.ReadLocalPolicy(currentManifest, current)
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
	paths := []string{manifest.ManifestPath, hostops.TrustPath(manifest), manifest.HostPolicyFile, pluginprobe.PolicyPath(manifest)}
	changes, watchErr := credentials.WatchLocalFiles(runCtx, paths...)
	checkedPaths := pluginAuthorizationPaths(paths)
	checked, metadataOK := pluginAuthorizationMetadata(checkedPaths)
	if !approved() {
		return result
	}

	// File events trigger full validation. The fallback also checks ancestors
	// for changes the watch on the immediate parent may not see.
	interval := time.Second
	if watchErr != nil {
		interval = 200 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	finished := make(chan sandboxResult, 1)
	go func() {
		value, err := pluginprobe.RunTask(runCtx, manifest, lease)
		finished <- sandboxResult{value, err}
	}()
	for {
		periodic := false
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
			periodic = true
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
		next, valid := pluginAuthorizationMetadata(checkedPaths)
		if periodic && changes != nil && metadataOK && valid && slices.Equal(checked, next) {
			continue
		}
		if !approved() {
			cancel()
			<-finished
			return result
		}
		checked, metadataOK = next, valid
	}
}

type pluginAuthorizationFile struct {
	device, inode uint64
	mode, uid     uint32
	changed       unix.Timespec
}

func pluginAuthorizationPaths(paths []string) []string {
	seen := make(map[string]bool)
	var checked []string
	for _, path := range paths {
		for path = filepath.Clean(path); !seen[path]; path = filepath.Dir(path) {
			seen[path] = true
			checked = append(checked, path)
		}
	}
	return checked
}

func pluginAuthorizationMetadata(paths []string) ([]pluginAuthorizationFile, bool) {
	files := make([]pluginAuthorizationFile, 0, len(paths))
	for _, path := range paths {
		var stat unix.Stat_t
		if unix.Lstat(path, &stat) != nil {
			return nil, false
		}
		files = append(files, pluginAuthorizationFile{
			device: uint64(stat.Dev), inode: stat.Ino, mode: stat.Mode, uid: stat.Uid, changed: stat.Ctim,
		})
	}
	return files, true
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
