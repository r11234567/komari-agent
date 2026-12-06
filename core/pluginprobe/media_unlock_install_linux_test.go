package pluginprobe

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"github.com/r11234567/komari-proto/signatures"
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

func TestMediaUnlockPresetPreservesExistingDestinations(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("KOMARI_TEST_TRUSTED_TEMP") != "1" {
		t.Skip("requires root and a private root-owned TMPDIR")
	}
	dir := t.TempDir()
	m := &hostops.Manifest{
		Version: hostops.ManifestVersion, ServiceName: "media-lab", ServiceUser: "komari", InitSystem: "systemd",
		ManifestPath: filepath.Join(dir, "manifest.json"), HostPolicyFile: filepath.Join(dir, "policy.json"),
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := hostops.Trust{
		Version: 2, AgentID: "media-node", ServiceID: m.ServiceName, ServiceUser: "daemon", Endpoint: "http://127.0.0.1",
		PanelKeys: []credentials.PinnedKey{{KeyID: "media-test", Algorithm: int32(signatures.Ed25519), Value: base64.StdEncoding.EncodeToString(pub)}},
	}
	policy := hostops.Policy{
		Version: hostops.ManifestVersion, ServiceID: m.ServiceName,
		PrivilegeMode: int32(reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_NON_ROOT),
	}
	for path, data := range map[string]any{
		m.ManifestPath: m, m.HostPolicyFile: policy,
		hostops.TrustPath(m): trust,
	} {
		if err := hostops.WriteJSON(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := HostTrust(m); err == nil {
		t.Fatal("root caller accepted an Agent configured for a non-root service")
	}
	policy.PrivilegeMode = int32(reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_ROOT)
	if err := hostops.WriteJSON(m.HostPolicyFile, policy, 0600); err != nil {
		t.Fatal(err)
	}
	created, err := InitializeMediaUnlockPreset(m, "ai")
	if !created || err != nil {
		t.Fatalf("initializing preset: created=%t, err=%v", created, err)
	}
	hosts, err := loadMediaUnlockPolicy(m)
	if _, ok := hosts["chatgpt.com"]; !ok || err != nil {
		t.Fatalf("expected preset domains: %v, %v", hosts, err)
	}
	path := mediaUnlockPolicyPath(m)
	if err := hostops.WriteJSON(path, mediaUnlockPolicy{Hosts: []string{"example.org"}}, 0600); err != nil {
		t.Fatal(err)
	}
	created, err = InitializeMediaUnlockPreset(m, "ai")
	if created || err != nil {
		t.Fatalf("reapplying preset: created=%t, err=%v", created, err)
	}
	hosts, err = loadMediaUnlockPolicy(m)
	if _, ok := hosts["example.org"]; !ok || len(hosts) != 1 || err != nil {
		t.Fatalf("existing destination policy changed: %v, %v", hosts, err)
	}
}

func TestMediaUnlockPresetsContainValidSortedDNSHosts(t *testing.T) {
	ai := MediaUnlockPreset("ai")
	streaming := MediaUnlockPreset("streaming")
	all := MediaUnlockPreset("all")
	if len(ai) == 0 || len(streaming) == 0 || len(all) <= len(ai) || len(all) <= len(streaming) {
		t.Fatalf("unexpected preset lengths: ai=%d streaming=%d all=%d", len(ai), len(streaming), len(all))
	}
	if invalid := MediaUnlockPreset("unknown"); len(invalid) != 0 {
		t.Fatalf("unexpected unknown preset: %v", invalid)
	}
	for _, list := range [][]string{ai, streaming, all} {
		for _, host := range list {
			if !mediaUnlockDNSName.MatchString(host) {
				t.Fatalf("invalid preset DNS host %q", host)
			}
		}
	}
}
