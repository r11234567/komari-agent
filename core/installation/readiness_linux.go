//go:build linux

package installation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/hostops"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
)

var (
	systemdUnitDir   = "/etc/systemd/system"
	isContainerCheck = detectLinuxContainer
	isTimerActiveFn  = checkSystemdTimerActive
)

func detectLinuxContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		text := strings.ToLower(string(data))
		for _, token := range []string{"docker", "kubepods", "containerd", "podman", "cri-o"} {
			if strings.Contains(text, token) {
				return true
			}
		}
	}
	return false
}

func checkSystemdTimerActive(unitName string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if path, err := exec.LookPath("systemctl"); err == nil {
		return exec.CommandContext(ctx, path, "is-active", "--quiet", unitName).Run() == nil
	}
	_, err := os.Stat(filepath.Join(systemdUnitDir, "timers.target.wants", unitName))
	return err == nil
}

func isRegularExecutable(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func isRegularFile(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func observePanelUpgradeReadiness(_ *flags_pkg.Config, manifest *hostops.Manifest) *reportv1.PanelUpgradeReadiness {
	res := &reportv1.PanelUpgradeReadiness{}
	if isContainerCheck() {
		res.Reason = "container"
		return res
	}
	if manifest == nil || strings.TrimSpace(manifest.ServiceName) == "" {
		res.Reason = "missing_manifest"
		return res
	}
	if manifest.InitSystem != "systemd" {
		res.Reason = "non_systemd"
		return res
	}
	res.HostToolPresent = isRegularExecutable(manifest.HostTool)
	if !res.HostToolPresent {
		res.Reason = "missing_host_tool"
		return res
	}
	trustPath := ""
	if strings.TrimSpace(manifest.HostPolicyFile) != "" {
		trustPath = filepath.Join(filepath.Dir(manifest.HostPolicyFile), manifest.ServiceName+".trust.json")
	}
	res.TrustConfigured = isRegularFile(trustPath)
	if !res.TrustConfigured {
		res.Reason = "missing_trust"
		return res
	}
	unitBase := "komari-trust-renew-" + manifest.ServiceName
	serviceExists := isRegularFile(filepath.Join(systemdUnitDir, unitBase+".service"))
	timerExists := isRegularFile(filepath.Join(systemdUnitDir, unitBase+".timer"))
	res.TimerInstalled = serviceExists && timerExists
	if !res.TimerInstalled {
		res.Reason = "missing_timer"
		return res
	}
	res.TimerActive = isTimerActiveFn(unitBase + ".timer")
	if !res.TimerActive {
		res.Reason = "timer_inactive"
		return res
	}
	res.Ready = true
	res.Reason = "ok"
	return res
}
