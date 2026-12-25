//go:build windows

package rescue

import (
	"os"
	"path/filepath"
	"testing"

	rescuev1 "github.com/r11234567/komari-proto/gen/go/komari/rescue/v1"
)

func TestWindowsIsolationSnapshotValidationAndBackup(t *testing.T) {
	empty := isolationState{
		Mode: rescuev1.NetworkIsolationMode_NETWORK_ISOLATION_MODE_CONTROL_PLANE_ONLY,
	}
	if err := validateFirewallSnapshot(empty); err == nil {
		t.Fatal("CONTROL_PLANE_ONLY isolation with empty Profiles must be rejected")
	}

	cfg := ActionConfig{IsolationStatePath: filepath.Join(t.TempDir(), "network-isolation.json")}
	first := isolationState{
		Mode: rescuev1.NetworkIsolationMode_NETWORK_ISOLATION_MODE_CONTROL_PLANE_ONLY,
		Profiles: []firewallProfile{
			{Name: "Domain", DefaultInboundAction: "Block", DefaultOutboundAction: "Allow"},
		},
	}
	if err := saveIsolationState(cfg, first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.DisabledRules = []string{"rule-1"}
	if err := saveIsolationState(cfg, second); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.IsolationStatePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIsolationState(cfg); err == nil {
		t.Fatal("corrupt primary isolation state should fail load")
	}
	bak, err := loadIsolationStateFile(cfg.IsolationStatePath + ".bak")
	if err != nil || len(bak.Profiles) != 1 {
		t.Fatalf("expected valid backup snapshot, got %+v err=%v", bak, err)
	}
}
