//go:build linux

package installation

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari-agent/core/hostops"
)

func TestObservePanelUpgradeReadinessMatrix(t *testing.T) {
	origUnitDir := systemdUnitDir
	origContainer := isContainerCheck
	origActive := isTimerActiveFn
	t.Cleanup(func() {
		systemdUnitDir = origUnitDir
		isContainerCheck = origContainer
		isTimerActiveFn = origActive
	})

	dir := t.TempDir()
	unitDir := filepath.Join(dir, "systemd")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	systemdUnitDir = unitDir
	isContainerCheck = func() bool { return false }
	timerActive := false
	isTimerActiveFn = func(string) bool { return timerActive }

	// Container.
	isContainerCheck = func() bool { return true }
	if got := observePanelUpgradeReadiness(nil, nil); got.Ready || got.Reason != "container" {
		t.Fatalf("container case = %+v", got)
	}
	isContainerCheck = func() bool { return false }

	// Missing manifest.
	if got := observePanelUpgradeReadiness(nil, nil); got.Ready || got.Reason != "missing_manifest" {
		t.Fatalf("missing_manifest case = %+v", got)
	}

	// Non-systemd.
	if got := observePanelUpgradeReadiness(nil, &hostops.Manifest{ServiceName: "svc", InitSystem: "openrc"}); got.Ready || got.Reason != "non_systemd" {
		t.Fatalf("non_systemd case = %+v", got)
	}

	hostTool := filepath.Join(dir, "komari-host")
	policyFile := filepath.Join(dir, "svc.policy.json")
	trustFile := filepath.Join(dir, "svc.trust.json")
	m := &hostops.Manifest{
		ServiceName:    "svc",
		InitSystem:     "systemd",
		HostTool:       hostTool,
		HostPolicyFile: policyFile,
	}

	// Missing host tool.
	if got := observePanelUpgradeReadiness(nil, m); got.Ready || got.Reason != "missing_host_tool" {
		t.Fatalf("missing_host_tool case = %+v", got)
	}
	if err := os.WriteFile(hostTool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Missing trust.
	if got := observePanelUpgradeReadiness(nil, m); got.Ready || got.Reason != "missing_trust" || !got.HostToolPresent {
		t.Fatalf("missing_trust case = %+v", got)
	}
	if err := os.WriteFile(trustFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Missing timer.
	if got := observePanelUpgradeReadiness(nil, m); got.Ready || got.Reason != "missing_timer" || !got.TrustConfigured {
		t.Fatalf("missing_timer case = %+v", got)
	}
	for _, suffix := range []string{".service", ".timer"} {
		if err := os.WriteFile(filepath.Join(unitDir, "komari-trust-renew-svc"+suffix), []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Timer inactive.
	if got := observePanelUpgradeReadiness(nil, m); got.Ready || got.Reason != "timer_inactive" || !got.TimerInstalled {
		t.Fatalf("timer_inactive case = %+v", got)
	}

	// Fully ready.
	timerActive = true
	got := observePanelUpgradeReadiness(nil, m)
	if !got.Ready || got.Reason != "ok" || !got.HostToolPresent || !got.TrustConfigured || !got.TimerInstalled || !got.TimerActive {
		t.Fatalf("ok case = %+v", got)
	}
}
