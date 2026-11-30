package hostcmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/internal/qgaaudit"
)

// Opt-in: real Debian systemd, bundled Host, no pre-existing QGA installation.
func TestQGAInstallAndRestore(t *testing.T) {
	host := os.Getenv("KOMARI_TEST_QGA_HOST")
	if host == "" {
		t.Skip("requires disposable systemd guest")
	}
	for _, f := range []string{qgaaudit.ConsentPath, qgaUnitDir + qgaUnits[0], qgaUnitDir + qgaUnits[1]} {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Fatalf("requires absent %s", f)
		}
	}
	m := &hostops.Manifest{ServiceName: "komari-test-qga", HostTool: host}
	trust := &hostops.Trust{AgentID: "fixture"}
	j := &hostJournal{dir: filepath.Dir(host)}
	t.Cleanup(func() {
		if !j.QGAInstalling {
			return
		}
		if err := stopInstalledQGA(m, trust); err != nil {
			t.Error(err)
			return
		}
		if err := j.restoreFiles(); err != nil {
			t.Error(err)
			return
		}
		if _, err := systemctl("daemon-reload"); err != nil {
			t.Error(err)
		}
		if qgaaudit.Consented(m.ServiceName, trust.AgentID) {
			t.Error("rollback retained consent")
		}
		for _, unit := range qgaUnits {
			state, err := qgaUnitState(unit)
			if err != nil || state["LoadState"] != "not-found" || state["ActiveState"] != "inactive" {
				t.Errorf("rollback %s: %v, %v", unit, state, err)
			}
		}
	})
	if err := installQGATransaction(m, trust, j); err != nil {
		t.Fatal(err)
	}
	if !qgaaudit.Consented(m.ServiceName, trust.AgentID) {
		t.Fatal("missing consent")
	}
	if _, err := systemctl("is-active", "--quiet", qgaUnits[0]); err != nil {
		t.Fatal(err)
	}
}
