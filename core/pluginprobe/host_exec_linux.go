//go:build linux

package pluginprobe

import (
	"context"
	"crypto/sha256"
	"errors"
	"log"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const defaultHostExecTimeout = 45 * time.Second

func runHostExec(parent context.Context, _ *hostops.Manifest, lease *pluginjobv1.PluginLease) (proto.Message, error) {
	task, _ := pluginjob.ByGrant(lease.GetGrant())
	value, valid := task.Parameters(lease)
	req, _ := value.(*pluginjobv1.HostExecRequest)
	if !valid || req == nil || strings.TrimSpace(req.Command) == "" {
		return nil, errors.New("invalid host.exec parameters")
	}
	return executeHostExec(parent, lease.GetGrant(), req)
}

func executeHostExec(parent context.Context, grant *pluginjobv1.PluginGrant, req *pluginjobv1.HostExecRequest) (*pluginjobv1.HostExecResult, error) {
	timeout := defaultHostExecTimeout
	if req.TimeoutSeconds > 0 {
		secs := min(req.TimeoutSeconds, uint32(pluginjob.MaxExecTimeoutSeconds))
		timeout = time.Duration(secs) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmdHash := sha256.Sum256([]byte(req.Command))
	started := time.Now()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", req.Command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = time.Second
	capture := newExecOutputCapture(pluginjob.MaxExecOutputBytes)
	cmd.Stdout = capture.stdoutWriter()
	cmd.Stderr = capture.stderrWriter()

	runErr := cmd.Run()
	exitCode := int32(0)
	timedOut := false
	if errors.Is(parent.Err(), context.Canceled) {
		log.Printf("SECURITY AUDIT host.exec cancelled plugin=%s sha256=%s grant=%s cmd_sha256=%x duration_ms=%d",
			grant.GetPluginId(), grant.GetPackageSha256(), grant.GetGrantId(), cmdHash, time.Since(started).Milliseconds())
		return nil, parent.Err()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		exitCode = 124
		timedOut = true
	} else if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			log.Printf("SECURITY AUDIT host.exec failed plugin=%s sha256=%s grant=%s cmd_sha256=%x err=%v",
				grant.GetPluginId(), grant.GetPackageSha256(), grant.GetGrantId(), cmdHash, runErr)
			return nil, runErr
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			exitCode = int32(ws.ExitStatus())
		} else {
			exitCode = 1
		}
	}
	stdout, stderr, truncated := capture.finalize()
	log.Printf("SECURITY AUDIT host.exec completed plugin=%s sha256=%s grant=%s cmd_sha256=%x exit=%d timed_out=%t truncated=%t duration_ms=%d",
		grant.GetPluginId(), grant.GetPackageSha256(), grant.GetGrantId(), cmdHash, exitCode, timedOut, truncated, time.Since(started).Milliseconds())
	return &pluginjobv1.HostExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   exitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   timedOut,
	}, nil
}
