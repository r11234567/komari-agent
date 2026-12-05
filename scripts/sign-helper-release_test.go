//go:build ignore

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/signatures"
)

func TestSigningConfigurationRejectsMissingOrMismatchedAuthority(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "publisher.json")
	metadata, err := json.Marshal(publisherKey{"test-publisher", "Ed25519", base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, metadata, 0600); err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(private)
	malformed := append([]byte(nil), private...)
	copy(malformed[:ed25519.SeedSize], other[:ed25519.SeedSize])
	for _, tc := range []struct{ name, key, id, path string }{
		{"missing secret", "", "test-publisher", path},
		{"invalid encoding", "not-base64", "test-publisher", path},
		{"seed instead of private key", base64.StdEncoding.EncodeToString(private[:ed25519.SeedSize]), "test-publisher", path},
		{"missing key ID", encoded, "", path},
		{"wrong key ID", encoded, "different", path},
		{"wrong private key", base64.StdEncoding.EncodeToString(other), "test-publisher", path},
		{"inconsistent key halves", base64.StdEncoding.EncodeToString(malformed), "test-publisher", path},
		{"missing public metadata", encoded, "test-publisher", path + ".missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KOMARI_RELEASE_SIGNING_KEY", tc.key)
			t.Setenv("KOMARI_RELEASE_SIGNING_KEY_ID", tc.id)
			t.Setenv("KOMARI_RELEASE_SIGNING_PUBLIC_FILE", tc.path)
			t.Setenv("KOMARI_RELEASE_SIGNING_PUBLIC_JSON", "")
			_, _, err := classic.loadKey()
			if err == nil {
				t.Fatal("invalid signing configuration accepted")
			}
			if strings.Contains(err.Error(), encoded) || (tc.key != "" && strings.Contains(err.Error(), tc.key)) {
				t.Fatal("private key included in error")
			}
		})
	}
	t.Setenv("KOMARI_RELEASE_SIGNING_KEY", encoded)
	t.Setenv("KOMARI_RELEASE_SIGNING_KEY_ID", "test-publisher")
	t.Setenv("KOMARI_RELEASE_SIGNING_PUBLIC_FILE", path)
	t.Setenv("KOMARI_RELEASE_SIGNING_PUBLIC_JSON", "")
	if _, _, err := classic.loadKey(); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseSignerRoundTripAndPreflight(t *testing.T) {
	t.Setenv("GITHUB_REPOSITORY", "example/komari-agent")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.Mkdir("docs", 0700); err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(publisherKey{"test-publisher", "Ed25519", base64.StdEncoding.EncodeToString(public)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("docs/release-signing-key.json", metadata, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMARI_RELEASE_SIGNING_KEY", base64.StdEncoding.EncodeToString(private))
	t.Setenv("KOMARI_RELEASE_SIGNING_KEY_ID", "test-publisher")
	pqPublic, pqPrivate, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMARI_RELEASE_PQ_SIGNING_KEY_ID", "test-pq-publisher")
	if err := runMissingPQFields(t); err == nil {
		t.Fatal("preflight accepted a partially configured PQ publisher")
	}
	t.Setenv("KOMARI_RELEASE_PQ_SIGNING_KEY", base64.StdEncoding.EncodeToString(pqPrivate))
	pqPin, err := json.Marshal(publisherKey{"test-pq-publisher", "ML-DSA-65", base64.StdEncoding.EncodeToString(pqPublic)})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KOMARI_RELEASE_PQ_SIGNING_PUBLIC_JSON", string(pqPin))
	t.Run("official repository rejects a substitute publisher", func(t *testing.T) {
		t.Setenv("GITHUB_REPOSITORY", "r11234567/komari-agent")
		if _, _, err := pq.loadKey(); err == nil || !strings.Contains(err.Error(), "must match the installer and Host trust") {
			t.Fatalf("official signing returned %v for a substitute publisher", err)
		}
	})
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"sign-helper-release.go", "--check", "verified-pins"}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("helper.release.json"); !os.IsNotExist(err) {
		t.Fatal("preflight created a release manifest")
	}
	for _, pin := range []struct {
		file     string
		expected []byte
	}{
		{classic.public, metadata}, {pq.public, pqPin},
	} {
		got, err := os.ReadFile(filepath.Join("verified-pins", pin.file))
		if err != nil || strings.TrimSpace(string(got)) != string(pin.expected) {
			t.Fatalf("incorrect verified public pin %s: %v", pin.file, err)
		}
	}
	suffix := "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		suffix += ".exe"
	}
	name := "komari-agent-rescue" + suffix
	binary := []byte("test release artifact")
	if err := os.WriteFile(name, binary, 0600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"sign-helper-release.go", name, "1.2.85", runtime.GOOS, runtime.GOARCH}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(name + ".release.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest hostops.ReleaseManifest
	if err := json.Unmarshal(b, &manifest); err != nil {
		t.Fatal(err)
	}
	trust := &hostops.Trust{ReleaseKeys: []credentials.PinnedKey{{Algorithm: 1, KeyID: "test-publisher", Value: base64.StdEncoding.EncodeToString(public)}}}
	payload, err := hostops.VerifyRelease(trust, manifest, binary)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Version != "1.2.85" {
		t.Fatalf("unexpected release version: %s", payload.Version)
	}
	pqData, err := os.ReadFile(name + pq.manifest)
	if err != nil {
		t.Fatal(err)
	}
	var pqManifest hostops.ReleaseManifest
	if err := json.Unmarshal(pqData, &pqManifest); err != nil {
		t.Fatal(err)
	}
	if string(pqManifest.Payload) != string(manifest.Payload) || !signatures.Verify(signatures.MLDSA65, pqPublic, pqManifest.Payload, pqManifest.Signature) {
		t.Fatal("PQ release signature did not authenticate the same artifact")
	}
	if _, err := hostops.VerifyRelease(trust, manifest, []byte("tampered")); err == nil {
		t.Fatal("tampered artifact accepted")
	}
	manifest.Payload = append(manifest.Payload, ' ')
	if _, err := hostops.VerifyRelease(trust, manifest, binary); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	for _, component := range []string{"komari-agent", "komari-host"} {
		name := component + suffix
		if err := os.WriteFile(name, binary, 0o600); err != nil {
			t.Fatal(err)
		}
		os.Args[1] = name
		if err := run(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(name + ".release.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(public, manifest.Payload, manifest.Signature) {
			t.Fatal("published metadata signature did not verify")
		}
		if err := json.Unmarshal(manifest.Payload, &payload); err != nil || payload.Component != component {
			t.Fatalf("published metadata identifies %q; want %q: %v", payload.Component, component, err)
		}
	}

}

func runMissingPQFields(t *testing.T) error {
	t.Helper()
	saved := os.Args
	defer func() { os.Args = saved }()
	os.Args = []string{"sign-helper-release.go", "--check"}
	return run()
}
