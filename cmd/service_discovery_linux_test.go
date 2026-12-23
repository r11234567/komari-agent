//go:build linux

package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDiscoveryManifest(t *testing.T, path string, svc serviceConfig) {
	t.Helper()
	data, err := json.Marshal(svc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverRegisteredServiceManifestSingleIgnoresAuxiliaryFiles(t *testing.T) {
	registry := t.TempDir()
	restore := setServiceDiscoveryPathsForTest(registry, filepath.Join(t.TempDir(), "missing.json"))
	t.Cleanup(restore)

	wantCreds := "/usr/lib/komari/komari-agent/state/credentials.json"
	writeDiscoveryManifest(t, filepath.Join(registry, "komari-agent.json"), serviceConfig{
		ServiceName:     "komari-agent",
		ServiceUser:     "komari",
		InitSystem:      "systemd",
		CredentialsFile: wantCreds,
	})
	// Auxiliary JSON files in /etc/komari/services must be ignored.
	for _, aux := range []string{"komari-agent.policy.json", "komari-agent.trust.json", "komari-agent.migration-bootstrap.json", "komari-agent.ipqa-snapshot.json"} {
		if err := os.WriteFile(filepath.Join(registry, aux), []byte(`{"ignored":true}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	otherExe := filepath.Join(t.TempDir(), "komari-agent-latest")
	if err := os.WriteFile(otherExe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	origStandalone := standaloneMode
	origManifest := serviceManifestPath
	standaloneMode = false
	serviceManifestPath = ""
	t.Cleanup(func() {
		standaloneMode = origStandalone
		serviceManifestPath = origManifest
	})

	svc, err := readServiceConfig(otherExe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if svc == nil || svc.CredentialsFile != wantCreds {
		t.Fatalf("got %+v, want CredentialsFile=%q", svc, wantCreds)
	}
}

func TestDiscoverRegisteredServiceManifestMultipleAndExplicit(t *testing.T) {
	registry := t.TempDir()
	restore := setServiceDiscoveryPathsForTest(registry, filepath.Join(t.TempDir(), "missing.json"))
	t.Cleanup(restore)

	writeDiscoveryManifest(t, filepath.Join(registry, "a.json"), serviceConfig{
		ServiceName:     "a",
		ServiceUser:     "komari",
		InitSystem:      "systemd",
		CredentialsFile: "/var/lib/komari/a/credentials.json",
	})
	writeDiscoveryManifest(t, filepath.Join(registry, "b.json"), serviceConfig{
		ServiceName:     "b",
		ServiceUser:     "komari",
		InitSystem:      "systemd",
		CredentialsFile: "/var/lib/komari/b/credentials.json",
	})

	otherExe := filepath.Join(t.TempDir(), "komari-agent-latest")
	if err := os.WriteFile(otherExe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	origFlags := *flags
	origStandalone := standaloneMode
	origManifest := serviceManifestPath
	standaloneMode = false
	serviceManifestPath = ""
	flags.CredentialsFile = ""
	t.Cleanup(func() {
		*flags = origFlags
		standaloneMode = origStandalone
		serviceManifestPath = origManifest
	})

	_, err := readServiceConfig(otherExe)
	if err == nil || !strings.Contains(err.Error(), "multiple installed services found") {
		t.Fatalf("expected ambiguity error, got %v", err)
	}

	// Explicit --credentials-file bypasses the ambiguity error.
	flags.CredentialsFile = "/tmp/custom-credentials.json"
	svc, err := readServiceConfig(otherExe)
	if err != nil || svc != nil {
		t.Fatalf("expected nil service with explicit credentials, got svc=%+v err=%v", svc, err)
	}

	// --standalone bypasses discovery even without --credentials-file.
	flags.CredentialsFile = ""
	standaloneMode = true
	svc, err = readServiceConfig(otherExe)
	if err != nil || svc != nil {
		t.Fatalf("expected nil service in standalone mode, got svc=%+v err=%v", svc, err)
	}
}

func TestDiscoverRegisteredServiceManifestFallbackDefaultConfig(t *testing.T) {
	emptyRegistry := filepath.Join(t.TempDir(), "missing-registry")
	fallbackDir := t.TempDir()
	fallbackPath := filepath.Join(fallbackDir, "service-config.json")
	restore := setServiceDiscoveryPathsForTest(emptyRegistry, fallbackPath)
	t.Cleanup(restore)

	writeDiscoveryManifest(t, fallbackPath, serviceConfig{
		ServiceName:     "komari-agent",
		ServiceUser:     "komari",
		InitSystem:      "systemd",
		CredentialsFile: "state/credentials.json",
	})

	otherExe := filepath.Join(t.TempDir(), "komari-agent-latest")
	if err := os.WriteFile(otherExe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	origStandalone := standaloneMode
	origManifest := serviceManifestPath
	standaloneMode = false
	serviceManifestPath = ""
	t.Cleanup(func() {
		standaloneMode = origStandalone
		serviceManifestPath = origManifest
	})

	svc, err := readServiceConfig(otherExe)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := filepath.Join(fallbackDir, "state", "credentials.json")
	if svc == nil || svc.CredentialsFile != want {
		t.Fatalf("got %+v, want CredentialsFile=%q", svc, want)
	}
}
