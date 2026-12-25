package runtimeconfig

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRecoversFromBackupAndPreservesValidBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime-config.json")
	snap := Snapshot{
		ReportInterval: 2 * time.Second,
	}
	store, err := New(snap, path)
	if err != nil {
		t.Fatal(err)
	}
	snap.ReportInterval = 5 * time.Second
	if err := store.persist(persistedState{Current: snap}); err != nil {
		t.Fatal(err)
	}
	// Persist a second time so .bak is created with valid state (5s).
	snap.ReportInterval = 7 * time.Second
	if err := store.persist(persistedState{Current: snap}); err != nil {
		t.Fatal(err)
	}

	// Truncate primary file and verify New() recovers from .bak (5s) and heals primary.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := New(Snapshot{ReportInterval: time.Second}, path)
	if err != nil {
		t.Fatalf("expected recovery from .bak, got error: %v", err)
	}
	if got := recovered.Current().ReportInterval; got != 5*time.Second {
		t.Fatalf("recovered ReportInterval = %v, want 5s", got)
	}

	// Corrupt primary again and persist a new valid state; .bak must remain valid JSON (not overwritten with "{").
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap.ReportInterval = 9 * time.Second
	if err := recovered.persist(persistedState{Current: snap}); err != nil {
		t.Fatal(err)
	}
	bakData, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(bakData) == "{" {
		t.Fatal("persist overwrote valid .bak with corrupt primary file")
	}
}
