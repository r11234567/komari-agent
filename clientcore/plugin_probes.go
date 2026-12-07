package clientcore

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type pluginProbeSettings struct {
	Enabled bool              `json:"enable_plugin_probes"`
	Exports map[string]string `json:"plugin_exports"`
}

func (c *Client) pluginProbeSettings() pluginProbeSettings {
	if runtime.GOOS != "linux" || c.cfg == nil {
		return pluginProbeSettings{}
	}
	if c.cfg.ConfigFile == "" {
		return pluginProbeSettings{Enabled: c.cfg.EnablePluginProbes, Exports: c.cfg.PluginExports}
	}
	if c.hostManifest != nil && hostops.TrustedPath(c.cfg.ConfigFile) != nil {
		return pluginProbeSettings{}
	}
	file, err := os.Open(c.cfg.ConfigFile)
	if err != nil {
		return pluginProbeSettings{}
	}
	defer file.Close()
	const maxBootstrapBytes = 1 << 20
	var settings pluginProbeSettings
	data, err := io.ReadAll(io.LimitReader(file, maxBootstrapBytes+1))
	if err != nil || len(data) > maxBootstrapBytes || json.Unmarshal(data, &settings) != nil {
		return pluginProbeSettings{}
	}
	return settings
}

func advertisedProbeExports(settings pluginProbeSettings) []string {
	if runtime.GOOS != "linux" || !settings.Enabled || len(settings.Exports) > 32 {
		return nil
	}
	var names []string
	for name, directory := range settings.Exports {
		if !pluginjob.ValidExportName(name) {
			continue
		}
		root, err := pluginprobe.OpenProbeExport(directory)
		if err == nil {
			root.Close()
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (c *Client) policyPluginTasks(settings pluginProbeSettings, hasExports bool, flags pluginprobe.CapabilityFlags) []pluginjob.TaskKey {
	var keys []pluginjob.TaskKey
	if settings.Enabled {
		keys = append(keys, pluginjob.TaskKey{Name: "http.probe", Version: 1}, pluginjob.TaskKey{Name: "tcp.probe", Version: 1})
		if hasExports {
			keys = append(keys, pluginjob.TaskKey{Name: "export.read", Version: 1})
		}
	}
	file, err := os.Open("/proc/stat")
	if err == nil {
		defer file.Close()
		if _, err := pluginprobe.ReadCPU(file); err == nil {
			keys = append(keys, pluginjob.TaskKey{Name: "proc.sample", Version: 1})
		}
	}
	if flags.SupportsSandboxExec {
		keys = append(keys, pluginjob.TaskKey{Name: "sandbox.exec", Version: 1})
		if !flags.SandboxEgressDenied {
			keys = append(keys, pluginjob.TaskKey{Name: "sandbox.execNet", Version: 1})
		}
	}
	return keys
}

func (c *Client) sandboxEgressApproved() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	manifest := c.currentHostManifest()
	if manifest == nil && c.cfg != nil && c.cfg.ServiceManifestFile != "" {
		return false
	}
	return pluginprobe.SandboxEgressApproved(manifest)
}

func (c *Client) executePolicyPluginJob(ctx context.Context, lease *pluginjobv1.PluginLease, task pluginjob.Task) *pluginjobv1.ReportPluginJobRequest {
	report := &pluginjobv1.ReportPluginJobRequest{
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED,
		Error:   pluginjobv1.JobError_JOB_ERROR_TASK_UNSUPPORTED,
	}
	settings := c.pluginProbeSettings()
	parameters, valid := task.Parameters(lease)
	if !valid {
		return report
	}
	var value proto.Message
	var execErr error
	requiresProbeSetting := false
	switch p := parameters.(type) {
	case *pluginjobv1.ProcSampleRequest:
		file, err := os.Open("/proc/stat")
		if err == nil {
			defer file.Close()
			if sample, err := pluginprobe.ReadCPU(file); err == nil {
				value = &pluginjobv1.CpuStealSampleResult{
					ObservedAt: timestamppb.Now(), TotalTicks: sample.Total, StealTicks: sample.Steal,
				}
			}
		}
	case *pluginjobv1.SandboxExecRequest:
		allowNetwork := task.Name == "sandbox.execNet"
		if allowNetwork && !c.sandboxEgressApproved() {
			report.Error = pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED
			return report
		}
		var exports map[string]string
		if settings.Enabled && len(p.ExportNames) > 0 {
			exports = settings.Exports
		}
		value, execErr = pluginprobe.RunSandboxExec(ctx, c.currentHostManifest(), lease.GetGrant().GetPluginId(), p, allowNetwork, exports)
		if allowNetwork && !c.sandboxEgressApproved() {
			report.Error = pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED
			return report
		}
	case *pluginjobv1.HttpProbeRequest:
		requiresProbeSetting = true
		if !settings.Enabled {
			return report
		}
		run, cancel := context.WithCancel(ctx)
		finished := make(chan *pluginjobv1.HttpProbeResult, 1)
		go func() { finished <- pluginprobe.RunHTTPProbe(run, p) }()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		defer cancel()
		for value == nil {
			select {
			case result := <-finished:
				if !c.pluginProbeSettings().Enabled {
					return report
				}
				value = result
			case <-ticker.C:
				if !c.pluginProbeSettings().Enabled {
					cancel()
					<-finished
					return report
				}
			}
		}
	case *pluginjobv1.TcpProbeRequest:
		requiresProbeSetting = true
		if !settings.Enabled {
			return report
		}
		value = pluginprobe.RunTCPProbe(ctx, p)
	case *pluginjobv1.ExportReadRequest:
		requiresProbeSetting = true
		if !settings.Enabled {
			return report
		}
		directory := settings.Exports[p.ExportName]
		if directory == "" || len(settings.Exports) > 32 {
			return report
		}
		value = pluginprobe.ReadProbeExport(directory, p.RelativePath)
		if c.pluginProbeSettings().Exports[p.ExportName] != directory {
			return report
		}
	}
	if requiresProbeSetting && !c.pluginProbeSettings().Enabled {
		return report
	}
	if ctx.Err() != nil {
		report.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED
		report.Error = pluginjobv1.JobError_JOB_ERROR_CANCELLED
		if ctx.Err() == context.DeadlineExceeded {
			report.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED
			report.Error = pluginjobv1.JobError_JOB_ERROR_DEADLINE_EXCEEDED
		}
		return report
	}
	if execErr != nil || value == nil || !task.SetWireResult(report, value, true) {
		report.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
		report.Error = pluginjobv1.JobError_JOB_ERROR_PROBE_FAILED
		return report
	}
	report.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED
	report.Error = pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED
	return report
}
