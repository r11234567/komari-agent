//go:build linux

package hostcmd

import (
	"os"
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
}
