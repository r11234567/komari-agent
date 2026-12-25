package hostops

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/r11234567/komari-proto/signatures"
)

func TestAtomicMetadataCreateAndReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	for _, revision := range []uint64{1, 2} {
		want := Policy{Version: ManifestVersion, ServiceID: "metadata-test", HostRevision: revision}
		if err := WriteJSON(path, &want, 0o600); err != nil {
			t.Fatalf("publish revision %d: %v", revision, err)
		}
		var got Policy
		if err := ReadJSON(path, &got, false); err != nil {
			t.Fatal(err)
		}
		if got.Version != want.Version || got.ServiceID != want.ServiceID || got.HostRevision != revision {
			t.Fatalf("read after replacement: got %+v, want %+v", got, want)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "policy.json" {
		t.Fatalf("temporary files remain after successful replacement: %v", entries)
	}
}

func TestAtomicMetadataRejectsSymlinkAndTrailingJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, []byte(`{} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := ReadJSON(path, &m, false); err == nil {
		t.Fatal("trailing metadata accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := AtomicWrite(link, []byte(`{}`), 0o600); err == nil {
		t.Fatal("symlink destination accepted")
	}
}
func TestDaemonOwnedAncestorIsNotTrusted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("test"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := TrustedPath(path); err == nil {
		t.Fatal("user-writable ancestor trusted")
	}
}

func TestAtomicCopyFilePreservesModeAndRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	payload := []byte("\x7fELFstreaming-copy-test")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicCopyFile(dst, src, 0o755); err != nil {
		t.Fatalf("AtomicCopyFile failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("copied content mismatch: got %q want %q", got, payload)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("mode mismatch: got %o want %o", info.Mode().Perm(), 0o755)
		}
	}
	// Directory destination must be rejected.
	subDir := filepath.Join(dir, "dir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := AtomicCopyFile(subDir, src, 0o755); err == nil {
		t.Fatal("expected directory destination to be rejected")
	}
	// Directory source must be rejected.
	if err := AtomicCopyFile(filepath.Join(dir, "dst2"), subDir, 0o755); err == nil {
		t.Fatal("expected directory source to be rejected")
	}
	// Symlink destination must be rejected when supported.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dst, link); err == nil {
		if err := AtomicCopyFile(link, src, 0o755); err == nil {
			t.Fatal("expected symlink destination to be rejected")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if len(entry.Name()) > 8 && entry.Name()[:8] == ".komari-" {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}
}

func TestVerifyComponentReleaseDigestWithPublisher(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("\x7fELFrelease-digest-test")
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	payloadBytes, err := json.Marshal(ReleasePayload{
		Schema:    "komari.release.v1",
		Component: "komari-agent",
		Version:   "v2.4.11",
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		SHA256:    digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest := ReleaseManifest{
		Payload:   payloadBytes,
		KeyID:     "test-ed25519",
		Signature: ed25519.Sign(priv, payloadBytes),
	}
	keys := []credentials.PinnedKey{{
		Algorithm: int32(signatures.Ed25519),
		KeyID:     "test-ed25519",
		Value:     base64.StdEncoding.EncodeToString(pub),
	}}
	got, err := VerifyComponentReleaseDigestWithPublisher(signatures.Ed25519, keys, manifest, digest, "komari-agent")
	if err != nil || got.Version != "v2.4.11" {
		t.Fatalf("valid digest rejected: payload=%+v err=%v", got, err)
	}
	wrong := hex.EncodeToString(make([]byte, sha256.Size))
	if _, err := VerifyComponentReleaseDigestWithPublisher(signatures.Ed25519, keys, manifest, wrong, "komari-agent"); err == nil {
		t.Fatal("mismatched digest was accepted")
	}
}
