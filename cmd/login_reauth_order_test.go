package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/privileged"
)

func TestPersistReauthIdentitySavesBeforeResettingPrivilegeState(t *testing.T) {
	dir := t.TempDir()
	credPath := filepath.Join(dir, "credentials.json")
	store, err := credentials.Open(credPath)
	if err != nil {
		t.Fatal(err)
	}
	privPath := filepath.Join(dir, "privileged.json")
	privStore, err := privileged.Open(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := privStore.Enqueue(privileged.Receipt{ID: "r-1"}); err != nil {
		t.Fatal(err)
	}

	// Force store.Save to fail by placing a directory at the target path (works even as root).
	if err := os.Mkdir(credPath, 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	id := credentials.Identity{
		Endpoint:    "https://panel.example",
		AgentID:     "agent-1",
		AccessToken: "at",
	}
	if err := persistReauthIdentity(store, id, privStore, &out); err == nil {
		t.Fatal("expected persistReauthIdentity to fail when credentials path is a directory")
	}
	if len(privStore.State().Outbox) != 1 {
		t.Fatalf("expected privileged state to remain intact on Save failure, got outbox=%v", privStore.State().Outbox)
	}

	// Now allow Save to succeed and verify privilegeState is reset afterward.
	if err := os.Remove(credPath); err != nil {
		t.Fatal(err)
	}
	if err := persistReauthIdentity(store, id, privStore, &out); err != nil {
		t.Fatalf("persistReauthIdentity failed unexpectedly: %v", err)
	}
	if len(privStore.State().Outbox) != 0 {
		t.Fatalf("expected privileged state to be reset after Save succeeded, got outbox=%v", privStore.State().Outbox)
	}
	if !strings.Contains(out.String(), "Privileged settings require fresh approval") {
		t.Fatalf("expected fresh-approval notice, got %q", out.String())
	}
}
