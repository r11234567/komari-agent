//go:build !linux

package pluginprobe

import (
	"context"
	"errors"
	"io"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

const (
	SandboxExecChildFlag     = "--sandbox-exec-child"
	SandboxExecNetRunnerFlag = "--sandbox-exec-net-runner"
)

func CheckOfflineSandbox(context.Context, *hostops.Manifest) error {
	return errors.New("plugin task sandboxes require Linux")
}

func RunSandboxExec(context.Context, *hostops.Manifest, string, *pluginjobv1.SandboxExecRequest, bool, map[string]string) (*pluginjobv1.SandboxExecResult, error) {
	return nil, errors.New("plugin task sandboxes require Linux")
}

func ExecSandboxChild(string) error {
	return errors.New("plugin task sandboxes require Linux")
}

func ExecSandboxNetRunner(io.Writer) error {
	return errors.New("plugin task sandboxes require Linux")
}
