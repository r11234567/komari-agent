//go:build !linux

package pluginprobe

import (
	"context"
	"errors"
	"io"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

// nonLinuxUnsupportedTasks mirrors the non-policy sandbox tasks in komari-proto/pluginjob.
var nonLinuxUnsupportedTasks = []string{
	"cpuSteal.sample",
	"ipqa.readSnapshot",
	"mediaUnlock.probe",
	"ipqa.readArchive",
}

func Availability(context.Context, *hostops.Manifest) (pluginjobv1.Availability, *hostops.Trust, []Grant, []pluginjob.TaskKey) {
	return pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, nil, nil, nil
}

func AvailabilityWithDiagnostics(context.Context, *hostops.Manifest) (pluginjobv1.Availability, pluginjobv1.SandboxDiagnostic, string, *hostops.Trust, []Grant, []pluginjob.TaskKey, []*pluginjobv1.TaskReadiness) {
	diagnostics := make([]*pluginjobv1.TaskReadiness, 0, len(nonLinuxUnsupportedTasks))
	for _, name := range nonLinuxUnsupportedTasks {
		task, ok := pluginjob.ByName(name)
		if !ok {
			continue
		}
		diagnostics = append(diagnostics, &pluginjobv1.TaskReadiness{
			Task:       task.Key().Ref(),
			Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_PLATFORM_UNSUPPORTED,
			Detail:     "requires-linux",
		})
	}
	return pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED, "requires-linux", nil, nil, nil, diagnostics
}

type CapabilityFlags struct {
	SandboxEgressApproved bool
	SandboxEgressDenied   bool
	SupportsSandboxExec   bool
	SupportsHostExec      bool
}

type CapabilitySnapshot struct {
	Availability          pluginjobv1.Availability
	SandboxDiagnostic     pluginjobv1.SandboxDiagnostic
	SandboxDetail         string
	Trust                 *hostops.Trust
	Grants                []Grant
	Supported             []pluginjob.TaskKey
	TaskDiagnostics       []*pluginjobv1.TaskReadiness
	Flags                 CapabilityFlags
	SupportsPreparePlugin bool
}

func ProbeCapabilities(ctx context.Context, m *hostops.Manifest) CapabilitySnapshot {
	availability, diag, detail, trust, grants, supported, taskDiags := AvailabilityWithDiagnostics(ctx, m)
	return CapabilitySnapshot{
		Availability:      availability,
		SandboxDiagnostic: diag,
		SandboxDetail:     detail,
		Trust:             trust,
		Grants:            grants,
		Supported:         supported,
		TaskDiagnostics:   taskDiags,
	}
}

func SandboxEgressApproved(*hostops.Manifest) bool {
	return false
}

func ReadCapabilityFlags(context.Context, *hostops.Manifest) CapabilityFlags {
	return CapabilityFlags{}
}

func SupportsPreparePlugin(context.Context, *hostops.Manifest) bool { return false }

func SandboxProbe(io.Writer, string) error {
	return errors.New("plugin task sandboxes require Linux")
}

func SandboxProbeAsNobody(io.Writer, string) error {
	return errors.New("plugin task sandboxes require Linux")
}
