package clientcore

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/internal/trafficwatch"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
)

// Keep snapshots outside the Agent state trees that Host may transfer to an
// unprivileged service account during a local identity change.
const managedTrafficRoot = "/var/lib/komari-traffic-monitoring"

type trafficHelperError struct{ reason string }

func (e *trafficHelperError) Error() string { return "traffic helper: " + e.reason }

func (c *Client) trafficMonitoringStatus() *reportv1.TrafficMonitoringStatus {
	if status := c.trafficMonitoring.Load(); status != nil {
		return status
	}
	state := reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_DISABLED
	if os.Getenv("KOMARI_TRAFFIC_EVIDENCE_INBOX") != "" {
		state = reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_MANUAL
	} else if os.Geteuid() != 0 {
		state = reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_REQUIRES_ROOT
	}
	return &reportv1.TrafficMonitoringStatus{State: state}
}

func (c *Client) monitoringEnabled() bool {
	if c.hostManifest == nil || c.hostTrust == nil || c.privilegedStore == nil {
		return false
	}
	settings := c.privilegedStore.Effective()
	if !settings.TrafficMonitoringEnabled || settings.RequiredPrivilegeMode != reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_ROOT {
		return false
	}
	policy, err := hostops.ReadPolicy(c.hostManifest)
	return err == nil && policy.PrivilegeMode == int32(settings.RequiredPrivilegeMode) &&
		(policy.HostSettings == nil || c.privilegedStore.State().AppliedRevision > policy.HostRevision || policy.HostSettings.TrafficMonitoringEnabled)
}

func (c *Client) runManagedTrafficMonitoring(ctx context.Context, identity credentials.Identity) {
	if os.Geteuid() != 0 || c.hostManifest == nil || c.hostTrust == nil || c.privilegedStore == nil || identity.EnrolledAt.IsZero() {
		return
	}
	stateDir := filepath.Join(managedTrafficRoot, c.hostManifest.ServiceName)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var config trafficwatch.Config
	var cancel context.CancelFunc
	var stopped chan error
	var nextDiscovery time.Time
	setState := func(state reportv1.TrafficMonitoringState, iface string, detail ...string) {
		status := &reportv1.TrafficMonitoringStatus{State: state, InterfaceName: iface}
		if len(detail) != 0 {
			status.Sampler = detail[0]
		}
		if len(detail) > 1 {
			status.ReasonCode = detail[1]
		}
		c.trafficMonitoring.Store(status)
	}
	stop := func() {
		if stopped != nil {
			cancel()
			<-stopped
			stopped = nil
		}
	}
	defer stop()

	for {
		if c.monitoringEnabled() {
			if now := time.Now(); !now.Before(nextDiscovery) {
				nextDiscovery = now.Add(30 * time.Second)
				next, err := trafficwatch.AutomaticConfig(stateDir)
				if err != nil {
					stop()
					setState(reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_NO_DEFAULT_INTERFACE, "")
					log.Printf("Traffic monitoring interface: %v", err)
				} else if stopped == nil || next.Interface != config.Interface || next.SplitRoute != config.SplitRoute || next.SevereBytes != config.SevereBytes {
					stop()
					config = next
					var workerCtx context.Context
					workerCtx, cancel = context.WithCancel(ctx)
					stopped = make(chan error, 1)
					setState(reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_STARTING, config.Interface)
					go c.collectManagedTraffic(workerCtx, identity, config, stopped, setState)
				}
			}
		} else {
			stop()
			nextDiscovery = time.Time{}
			if status := c.trafficMonitoring.Load(); status != nil && status.State != reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_DISABLED {
				setState(reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_DISABLED, "")
			}
		}
		select {
		case <-ctx.Done():
			return
		case err := <-stopped:
			cancel()
			stopped = nil
			reason := "helper_failed"
			var helperErr *trafficHelperError
			if errors.As(err, &helperErr) {
				reason = helperErr.reason
			}
			setState(reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_CAPTURE_UNAVAILABLE, config.Interface, "", reason)
			log.Printf("Traffic monitoring capture stopped: %v", err)
		case <-ticker.C:
		}
	}
}

func (c *Client) collectManagedTraffic(ctx context.Context, identity credentials.Identity, config trafficwatch.Config, stopped chan<- error, setState func(reportv1.TrafficMonitoringState, string, ...string)) {
	if err := hostops.TrustedPath(filepath.Dir(managedTrafficRoot)); err != nil {
		stopped <- err
		return
	}
	if err := os.Mkdir(managedTrafficRoot, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		stopped <- err
		return
	}
	if err := hostops.TrustedPath(managedTrafficRoot); err != nil {
		stopped <- err
		return
	}
	err := c.runTrafficHelper(ctx, identity, config, setState)
	stopped <- err
}

func (c *Client) runTrafficHelper(ctx context.Context, identity credentials.Identity, cfg trafficwatch.Config, setState func(reportv1.TrafficMonitoringState, string, ...string)) error {
	if filepath.Dir(cfg.StateDir) != managedTrafficRoot || cfg.StateDir == managedTrafficRoot {
		return errors.New("invalid managed traffic state path")
	}
	capabilities := "-all,+net_admin"
	// CAP_BPF was introduced with CAP_PERFMON; old kernels degrade instead
	// of granting the collector all of CAP_SYS_ADMIN.
	if data, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if last, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && last >= 39 {
			capabilities += ",+bpf,+perfmon"
		}
	}
	const setpriv = "/usr/bin/setpriv"
	if err := hostops.TrustedPath(setpriv); err != nil {
		reason := "helper_setpriv_untrusted"
		if errors.Is(err, os.ErrNotExist) {
			reason = "helper_setpriv_unavailable"
		}
		return errors.Join(&trafficHelperError{reason}, err)
	}
	executable := c.hostManifest.Executable
	if err := hostops.TrustedPath(executable); err != nil {
		return err
	}
	args := []string{"--no-new-privs", "--bounding-set=" + capabilities, "--", executable,
		"traffic-managed-helper", "--state-dir", cfg.StateDir, "--interface", cfg.Interface}
	if cfg.SplitRoute {
		args = append(args, "--split-route")
	}
	if cfg.SevereBytes != 0 {
		args = append(args, "--severe-bytes", strconv.FormatUint(cfg.SevereBytes, 10))
	}
	cmd := exec.CommandContext(ctx, setpriv, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 8 * time.Second
	read, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer read.Close()
	cmd.ExtraFiles = []*os.File{write}
	// Linux ties Pdeathsig to the creating OS thread. Keep that thread
	// alive until Wait returns so the runtime cannot retire it mid-capture.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err = cmd.Start()
	write.Close()
	if err != nil {
		return errors.Join(&trafficHelperError{"helper_exec_failed"}, err)
	}
	// The pipe closes even if the child dies before acquiring collector.lock.
	ready, err := io.ReadAll(io.LimitReader(read, 128))
	if err != nil || len(ready) == 0 {
		return errors.Join(&trafficHelperError{"helper_not_ready"}, err, cmd.Wait())
	}
	sampler, reason, _ := strings.Cut(strings.TrimSpace(string(ready)), " ")
	if sampler == "error" {
		_ = cmd.Wait()
		return &trafficHelperError{reason}
	}
	setState(reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_RUNNING, cfg.Interface, sampler, reason)
	uploadCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.runTrafficEvidence(uploadCtx, identity, cfg.StateDir) }()
	err = cmd.Wait()
	cancel()
	<-done
	return errors.Join(&trafficHelperError{"helper_exited"}, err)
}
