//go:build linux

package hostcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
)

func TestPruneAllCompletedUpgradeBackupsPreservesPendingAndCorrupt(t *testing.T) {
	root := t.TempDir()
	jdir := filepath.Join(root, "journal")
	service := "komari-prune-test"
	m := &hostops.Manifest{
		ServiceName:  service,
		Executable:   filepath.Join(root, "komari-agent"),
		HostTool:     filepath.Join(root, "komari-host"),
		ManifestPath: filepath.Join(root, service+".json"),
	}
	origDir := journalDirFn
	origRead := readUpgradeJournalFn
	t.Cleanup(func() {
		journalDirFn = origDir
		readUpgradeJournalFn = origRead
	})
	journalDirFn = func(*hostops.Manifest) string { return jdir }
	readUpgradeJournalFn = func(path string, dst any) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, dst)
	}
	if err := os.MkdirAll(jdir, 0o700); err != nil {
		t.Fatal(err)
	}

	makeUpgradeDir := func(name, phase string) string {
		dir := filepath.Join(jdir, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "0"), bytes.Repeat([]byte("X"), 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		if phase == "corrupt" {
			if err := os.WriteFile(filepath.Join(dir, "upgrade.json"), []byte("{not-json"), 0o600); err != nil {
				t.Fatal(err)
			}
			return dir
		}
		data, err := json.Marshal(softwareUpgrade{
			Phase:    phase,
			Version:  "v2.5.0",
			Manifest: m.ManifestPath,
			Paths:    []string{m.Executable, m.HostTool},
			Modes:    []os.FileMode{0o755, 0o755},
			Active:   []bool{true},
			At:       time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "upgrade.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	c1 := makeUpgradeDir("upgrade-c1", "completed")
	c2 := makeUpgradeDir("upgrade-c2", "completed")
	c3 := makeUpgradeDir("upgrade-c3", "completed")
	r1 := makeUpgradeDir("upgrade-r1", "restored")
	pending := makeUpgradeDir("upgrade-pending", "replacing")
	corrupt := makeUpgradeDir("upgrade-corrupt", "corrupt")

	var out bytes.Buffer
	removed, err := pruneAllCompletedUpgradeBackups(m, &out)
	if err != nil {
		t.Fatalf("pruneAllCompletedUpgradeBackups returned error: %v", err)
	}
	if removed != 4 {
		t.Fatalf("removed = %d, want 4", removed)
	}
	for _, gone := range []string{c1, c2, c3, r1} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected terminal backup %s removed, err=%v", gone, err)
		}
	}
	for _, keep := range []string{pending, corrupt} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("expected pending/corrupt backup %s preserved, err=%v", keep, err)
		}
	}
	if hasCompletedUpgradeBackups(m) {
		t.Fatal("expected hasCompletedUpgradeBackups to return false after pruning all completed/restored dirs")
	}
}

func TestVerifyAgentHealthyAndConnectedGate(t *testing.T) {
	dir := t.TempDir()
	m := &hostops.Manifest{
		ServiceName:      "komari-agent",
		Executable:       "/usr/lib/komari/komari-agent/komari-agent",
		RuntimeStateFile: filepath.Join(dir, "runtime-config.json"),
	}
	origLive := liveServicePIDExeFn
	t.Cleanup(func() { liveServicePIDExeFn = origLive })

	livePID, liveExe := 4242, m.Executable
	liveServicePIDExeFn = func(*hostops.Manifest) (int, string, error) {
		return livePID, liveExe, nil
	}

	markerPath := agentConnectedMarkerPath(m)
	writeMarker := func(pid int, at time.Time) {
		data, err := json.Marshal(agentConnectedMarker{
			PID:         pid,
			StartupID:   "boot-1",
			Version:     "2.5.0",
			ConnectedAt: at.UTC().Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(markerPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	upgradeStart := time.Now().UTC()

	// Missing marker -> fail.
	if err := verifyAgentHealthyAndConnected(context.Background(), m, upgradeStart, 0); err == nil {
		t.Fatal("expected error when marker file is missing")
	}

	// Wrong PID -> fail.
	writeMarker(1111, upgradeStart.Add(time.Second))
	if err := verifyAgentHealthyAndConnected(context.Background(), m, upgradeStart, 0); err == nil {
		t.Fatal("expected error when marker PID differs from live MainPID")
	}

	// Stale timestamp predating upgrade start -> fail.
	writeMarker(livePID, upgradeStart.Add(-time.Second))
	if err := verifyAgentHealthyAndConnected(context.Background(), m, upgradeStart, 0); err == nil {
		t.Fatal("expected error when marker predates upgrade start")
	}

	// Symlink marker -> reject.
	realTarget := filepath.Join(dir, "real-marker.json")
	if err := os.Rename(markerPath, realTarget); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, markerPath); err != nil {
		t.Fatal(err)
	}
	if err := verifyAgentHealthyAndConnected(context.Background(), m, time.Time{}, 0); err == nil {
		t.Fatal("expected symlink marker to be rejected")
	}
	_ = os.Remove(markerPath)

	// Valid live PID + fresh connected_at -> pass.
	writeMarker(livePID, upgradeStart.Add(time.Second))
	if err := verifyAgentHealthyAndConnected(context.Background(), m, upgradeStart, 0); err != nil {
		t.Fatalf("expected healthy connected agent to pass, got %v", err)
	}

	// Wrong executable -> fail.
	liveExe = "/tmp/evil"
	if err := verifyAgentHealthyAndConnected(context.Background(), m, upgradeStart, 0); err == nil {
		t.Fatal("expected mismatched executable to fail")
	}
}

func TestDownloadSignedComponentCancelsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	trust := &hostops.Trust{
		ReleaseKeys: []credentials.PinnedKey{{KeyID: "k1", Value: "AAAA"}},
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		return nil, r.Context().Err()
	})}
	destDir := t.TempDir()
	_, _, _, err := downloadSignedComponentToFile(ctx, trust, "komari-agent", "v2.5.0", client, destDir)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	entries, err := os.ReadDir(destDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no leftover staged files after cancel, found %d", len(entries))
	}
}
