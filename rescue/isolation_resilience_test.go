//go:build linux

package rescue

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rescuev1 "github.com/r11234567/komari-proto/gen/go/komari/rescue/v1"
)

func TestControlPlaneIsolationRulesAllowDNS(t *testing.T) {
	rules := controlPlaneIsolationRules([]net.IP{net.ParseIP("203.0.113.10")}, 443)
	for _, want := range []string{
		"udp dport 53 accept;",
		"tcp dport 53 accept;",
		"udp sport 53 ct state established accept;",
		"tcp sport 53 ct state established accept;",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing DNS rule %q in:\n%s", want, rules)
		}
	}
}

func TestSaveIsolationStateAtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rescue-isolation.json")
	cfg := ActionConfig{IsolationStatePath: path}
	want := isolationState{
		Mode:       rescuev1.NetworkIsolationMode_NETWORK_ISOLATION_MODE_CONTROL_PLANE_ONLY,
		Interfaces: []string{"eth0"},
		AppliedAt:  time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	}
	if err := saveIsolationState(cfg, want); err != nil {
		t.Fatalf("saveIsolationState: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got isolationState
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != want.Mode || len(got.Interfaces) != 1 || got.Interfaces[0] != "eth0" {
		t.Fatalf("got state %+v, want %+v", got, want)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected only final state file in dir, got %d entries", len(entries))
	}
}

func TestApplyNftScriptSubmitsAtomicFlushTransaction(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "nft.log")
	scriptFile := filepath.Join(dir, "nft-apply.conf")
	fakeNft := filepath.Join(dir, "nft")
	body := `#!/bin/sh
echo "$@" >> "` + logFile + `"
if [ "$1" = "-f" ]; then
  cat "$2" > "` + scriptFile + `"
fi
exit 0
`
	if err := os.WriteFile(fakeNft, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfg := ActionConfig{IsolationStatePath: filepath.Join(dir, "state.json")}
	rules := controlPlaneIsolationRules([]net.IP{net.ParseIP("203.0.113.10")}, 443)
	if err := applyNftScript(context.Background(), cfg, rules); err != nil {
		t.Fatalf("applyNftScript: %v", err)
	}
	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "delete table") {
		t.Fatalf("applyNftScript must not delete existing table before applying:\n%s", logged)
	}
	applied, err := os.ReadFile(scriptFile)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := "table inet " + linuxIsolationTable + " {}\nflush table inet " + linuxIsolationTable + "\n"
	if !strings.HasPrefix(string(applied), wantPrefix) {
		t.Fatalf("expected atomic flush prefix %q, got:\n%s", wantPrefix, applied)
	}
}
