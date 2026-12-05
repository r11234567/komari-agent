package pluginprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestMediaUnlockInstallerOnlyPublishesVerifiedBytes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("installation publishes a root-owned binary")
	}
	const release = "verified fixture"
	sum := sha256.Sum256([]byte(release))
	pin := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	path := filepath.Join(dir, mediaUnlockExecutable)
	if err := os.WriteFile(path, []byte("previous binary"), 0755); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/verified" {
			_, _ = w.Write([]byte(release))
			return
		}
		_, _ = w.Write([]byte("unverified fixture"))
	}))
	defer server.Close()
	if err := downloadMediaUnlockArtifact(t.Context(), server.Client(), server.URL+"/bad", path, pin); err == nil {
		t.Fatal("published an unverified binary")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "previous binary" {
		t.Fatalf("failed download changed the existing binary: %s, %v", data, err)
	}
	if err := downloadMediaUnlockArtifact(t.Context(), server.Client(), server.URL+"/verified", path, pin); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil || string(data) != release {
		t.Fatalf("expected verified binary: %s, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("unexpected executable mode: %v, %v", info, err)
	}
}
