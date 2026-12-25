//go:build linux

package hostcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
)

func TestValidateUpgradeJournalSupportsRescueAndNonRescueLayouts(t *testing.T) {
	m := &hostops.Manifest{
		ManifestPath: "/etc/komari/services/komari-agent.json",
		ServiceName:  "komari-agent.service",
		Executable:   "/opt/komari/komari-agent",
		HostTool:     "/opt/komari/komari-host",
	}

	// Non-rescue 2-path layout.
	nonRescue := &softwareUpgrade{
		Phase:    "prepared",
		Version:  "1.0.0",
		Manifest: m.ManifestPath,
		Paths:    []string{m.Executable, m.HostTool},
		Modes:    []os.FileMode{0o755, 0o755},
		Active:   []bool{true},
		At:       time.Now().UTC(),
	}
	if err := validateUpgradeJournal(m, nonRescue); err != nil {
		t.Fatalf("2-path non-rescue journal rejected: %v", err)
	}

	// Rescue 4-path layout.
	rescue := &softwareUpgrade{
		Phase:    "replacing",
		Version:  "1.0.0",
		Manifest: m.ManifestPath,
		Paths:    upgradePaths(m),
		Modes:    []os.FileMode{0o755, 0o755, 0o755, 0o600},
		Active:   []bool{true, true},
		At:       time.Now().UTC(),
	}
	if err := validateUpgradeJournal(m, rescue); err != nil {
		t.Fatalf("4-path rescue journal rejected: %v", err)
	}

	// Mismatched 3-path layout must still be rejected.
	bad := &softwareUpgrade{
		Phase:    "prepared",
		Manifest: m.ManifestPath,
		Paths:    []string{m.Executable, m.HostTool, "/tmp/other"},
		Modes:    []os.FileMode{0o755, 0o755, 0o755},
		Active:   []bool{true},
	}
	if err := validateUpgradeJournal(m, bad); err == nil {
		t.Fatal("invalid 3-path journal was accepted")
	}

	// Policy matching for all 4 (paths=2|4, helperInstalled=false|true) combinations.
	if err := pendingUpgradeMatchesPolicy(nonRescue, false); err != nil {
		t.Fatalf("2-path non-rescue journal should match helperInstalled=false: %v", err)
	}
	if err := pendingUpgradeMatchesPolicy(nonRescue, true); err == nil {
		t.Fatal("2-path non-rescue journal must conflict with helperInstalled=true")
	}
	if err := pendingUpgradeMatchesPolicy(rescue, true); err != nil {
		t.Fatalf("4-path rescue journal should match helperInstalled=true: %v", err)
	}
	if err := pendingUpgradeMatchesPolicy(rescue, false); err == nil {
		t.Fatal("4-path rescue journal must conflict with helperInstalled=false")
	}
}

func TestRejectPendingSoftwareUpgradeMessages(t *testing.T) {
	dir := t.TempDir()
	m := &hostops.Manifest{
		ManifestPath: filepath.Join(dir, "komari-agent.json"),
		ServiceName:  "komari-agent.service",
		Executable:   filepath.Join(dir, "komari-agent"),
		HostTool:     filepath.Join(dir, "komari-host"),
	}
	nonRescue := &softwareUpgrade{
		Phase:    "replacing",
		Version:  "1.0.0",
		Manifest: m.ManifestPath,
		Paths:    []string{m.Executable, m.HostTool},
		Modes:    []os.FileMode{0o755, 0o755},
		Active:   []bool{true},
		At:       time.Now().UTC(),
	}
	msg := pendingUpgradeRejectionMessage(nonRescue, "/var/lib/komari-host/komari-agent.service/upgrade-1")
	if !strings.Contains(msg, "software upgrade interrupted (phase=replacing);") || !strings.Contains(msg, "sync-panel-upgrade") {
		t.Fatalf("unexpected 2-path rejection message: %s", msg)
	}

	rescue := &softwareUpgrade{
		Phase:    "prepared",
		Version:  "1.0.0",
		Manifest: m.ManifestPath,
		Paths:    upgradePaths(m),
		Modes:    []os.FileMode{0o755, 0o755, 0o755, 0o600},
		Active:   []bool{true, true},
		At:       time.Now().UTC(),
	}
	msg = pendingUpgradeRejectionMessage(rescue, "/var/lib/komari-host/komari-agent.service/upgrade-2")
	if !strings.Contains(msg, "software upgrade interrupted (phase=prepared);") || !strings.Contains(msg, "rescue-capable release") {
		t.Fatalf("unexpected 4-path rejection message: %s", msg)
	}
}
