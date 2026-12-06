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

func Availability(context.Context, *hostops.Manifest) (pluginjobv1.Availability, *hostops.Trust, []Grant, []pluginjob.TaskKey) {
	return pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, nil, nil, nil
}

func AvailabilityWithDiagnostics(context.Context, *hostops.Manifest) (pluginjobv1.Availability, pluginjobv1.SandboxDiagnostic, *hostops.Trust, []Grant, []pluginjob.TaskKey, []*pluginjobv1.TaskReadiness) {
	return pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED, nil, nil, nil, nil
}

func SandboxProbe(io.Writer, string) error {
	return errors.New("plugin task sandboxes require Linux")
}
