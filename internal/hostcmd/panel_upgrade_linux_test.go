//go:build linux

package hostcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/signatures"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSendPanelUpgradeStatusLogging(t *testing.T) {
	statusCode := http.StatusOK
	respBody := `{"status":"ok"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	var out bytes.Buffer
	sendPanelUpgradeStatus(context.Background(), srv.Client(), srv.URL+"/api/agent-upgrade/status", []byte(`{}`), "downloading", &out)
	if out.Len() != 0 {
		t.Fatalf("expected no warning on HTTP 200, got %q", out.String())
	}

	statusCode = http.StatusBadRequest
	respBody = `{"message":"invalid upgrade status payload"}`
	sendPanelUpgradeStatus(context.Background(), srv.Client(), srv.URL+"/api/agent-upgrade/status", []byte(`{}`), "downloading", &out)
	got := out.String()
	if !strings.Contains(got, "HTTP 400") || !strings.Contains(got, "invalid upgrade status payload") {
		t.Fatalf("expected HTTP 400 warning with body snippet, got %q", got)
	}

	out.Reset()
	srv.Close()
	sendPanelUpgradeStatus(context.Background(), srv.Client(), srv.URL+"/api/agent-upgrade/status", []byte(`{}`), "failed", &out)
	if !strings.Contains(out.String(), "failed to report upgrade status") {
		t.Fatalf("expected network error warning, got %q", out.String())
	}
}

func TestDownloadSignedComponentToFileStreamsAndCleansUp(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := &hostops.Trust{
		ReleaseKeys: []credentials.PinnedKey{{
			Algorithm: int32(signatures.Ed25519),
			KeyID:     "stream-test",
			Value:     base64.StdEncoding.EncodeToString(pub),
		}},
	}
	makeSigned := func(component, version string, body []byte) []byte {
		sum := sha256.Sum256(body)
		payload, err := json.Marshal(hostops.ReleasePayload{
			Schema:    "komari.release.v1",
			Component: component,
			Version:   version,
			OS:        runtime.GOOS,
			Arch:      runtime.GOARCH,
			SHA256:    hex.EncodeToString(sum[:]),
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(hostops.ReleaseManifest{
			Payload:   payload,
			KeyID:     "stream-test",
			Signature: ed25519.Sign(priv, payload),
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	makeClient := func(meta, bin []byte, cl int64) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			data := bin
			contentLen := cl
			if strings.HasSuffix(r.URL.Path, ".release.json") {
				data = meta
				contentLen = int64(len(meta))
			}
			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: contentLen,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(data)),
			}, nil
		})}
	}

	// Valid ELF streams to file and verifies signature + SHA-256.
	destDir := t.TempDir()
	elf := append([]byte("\x7fELF"), bytes.Repeat([]byte("A"), 4096)...)
	meta := makeSigned("komari-agent", "v2.4.11", elf)
	staged, _, payload, err := downloadSignedComponentToFile(context.Background(), trust, "komari-agent", "v2.4.11", makeClient(meta, elf, int64(len(elf))), destDir)
	if err != nil {
		t.Fatalf("valid streaming download failed: %v", err)
	}
	if payload.Version != "v2.4.11" {
		t.Fatalf("unexpected version %q", payload.Version)
	}
	got, err := os.ReadFile(staged)
	if err != nil || !bytes.Equal(got, elf) {
		t.Fatalf("staged file mismatch: err=%v len=%d", err, len(got))
	}

	// Non-ELF must be rejected and leave no file behind.
	badDir := t.TempDir()
	nonELF := []byte("not-an-elf-binary")
	badMeta := makeSigned("komari-agent", "v2.4.11", nonELF)
	if _, _, _, err := downloadSignedComponentToFile(context.Background(), trust, "komari-agent", "v2.4.11", makeClient(badMeta, nonELF, int64(len(nonELF))), badDir); err == nil {
		t.Fatal("expected non-ELF artifact to be rejected")
	}
	if entries, err := os.ReadDir(badDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected clean dir after non-ELF rejection, got %v (err=%v)", entries, err)
	}

	// Bad digest must be rejected and leave no file behind.
	tamperDir := t.TempDir()
	tampered := append([]byte(nil), elf...)
	tampered[len(tampered)-1] ^= 1
	if _, _, _, err := downloadSignedComponentToFile(context.Background(), trust, "komari-agent", "v2.4.11", makeClient(meta, tampered, int64(len(tampered))), tamperDir); err == nil {
		t.Fatal("expected tampered digest artifact to be rejected")
	}
	if entries, err := os.ReadDir(tamperDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected clean dir after digest rejection, got %v (err=%v)", entries, err)
	}

	// Oversized Content-Length must be rejected before writing.
	sizeDir := t.TempDir()
	if _, _, _, err := downloadSignedComponentToFile(context.Background(), trust, "komari-agent", "v2.4.11", makeClient(meta, elf, (256<<20)+1), sizeDir); err == nil {
		t.Fatal("expected oversized artifact to be rejected")
	}
	if entries, err := os.ReadDir(sizeDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected clean dir after oversized rejection, got %v (err=%v)", entries, err)
	}
}

func TestCopyAndVerifyELFAndVerifyUpgradeBackups(t *testing.T) {
	dir := t.TempDir()
	valid := append([]byte("\x7fELF"), []byte("payload-bytes")...)
	dst := filepath.Join(dir, "staged")
	digest, err := copyAndVerifyELF(bytes.NewReader(valid), dst, 1024)
	if err != nil {
		t.Fatalf("copyAndVerifyELF failed on valid ELF: %v", err)
	}
	wantSum := sha256.Sum256(valid)
	if digest != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("digest mismatch: got %s want %s", digest, hex.EncodeToString(wantSum[:]))
	}
	// Oversized stream rejected and destination cleaned up.
	overDst := filepath.Join(dir, "over")
	if _, err := copyAndVerifyELF(bytes.NewReader(valid), overDst, int64(len(valid)-1)); err == nil {
		t.Fatal("expected oversized stream to fail")
	}
	if _, err := os.Lstat(overDst); !os.IsNotExist(err) {
		t.Fatalf("oversized staged file was not cleaned up: %v", err)
	}
	// Non-ELF stream rejected and destination cleaned up.
	badDst := filepath.Join(dir, "bad")
	if _, err := copyAndVerifyELF(bytes.NewReader([]byte("NOPE")), badDst, 1024); err == nil {
		t.Fatal("expected non-ELF stream to fail")
	}
	if _, err := os.Lstat(badDst); !os.IsNotExist(err) {
		t.Fatalf("non-ELF staged file was not cleaned up: %v", err)
	}

	// verifyUpgradeBackups rejects untrusted paths on non-root and validates ELF headers when root.
	m := &hostops.Manifest{ManifestPath: "/etc/komari/services/test.json", Executable: "/usr/lib/komari/test/agent", HostTool: "/usr/lib/komari/test/host"}
	s := &softwareUpgrade{Phase: "prepared", Manifest: m.ManifestPath, Paths: []string{m.Executable, m.HostTool}, Modes: []os.FileMode{0o755, 0o755}, Active: []bool{true}}
	if _, err := verifyUpgradeBackups(m, s, dir); err == nil {
		t.Fatal("expected missing/untrusted backups to be rejected")
	}
}

func TestSkipTerminalUpgradeReReportsStatus(t *testing.T) {
	intent := PanelUpgradeIntent{Nonce: "nonce-lost-1", TargetVersion: "v2.6.0"}
	for _, phase := range []string{"failed", "rolled_back"} {
		rec := &terminalUpgradeRecord{
			Nonce:         "nonce-lost-1",
			TargetVersion: "v2.6.0",
			Phase:         phase,
			Message:       "service health check failed",
		}
		var out bytes.Buffer
		var gotPhase, gotMsg string
		calls := 0
		skipped := skipTerminalUpgradeIfRecorded(intent, rec, false, &out, func(p, msg string) {
			calls++
			gotPhase, gotMsg = p, msg
		})
		if !skipped || calls != 1 || gotPhase != phase || gotMsg != rec.Message {
			t.Fatalf("expected skip+re-report for %s: skipped=%v calls=%d phase=%q msg=%q", phase, skipped, calls, gotPhase, gotMsg)
		}
		if !strings.Contains(out.String(), "re-reporting terminal status") {
			t.Fatalf("expected re-report log message, got %q", out.String())
		}

		// allowDowngrade=true must not skip or re-report.
		calls = 0
		if skipTerminalUpgradeIfRecorded(intent, rec, true, &out, func(string, string) { calls++ }) || calls != 0 {
			t.Fatalf("expected allowDowngrade=true not to skip or re-report for %s", phase)
		}

		// A newer nonce must proceed instead of skipping.
		calls = 0
		newIntent := PanelUpgradeIntent{Nonce: "nonce-fresh-2", TargetVersion: "v2.6.0"}
		if skipTerminalUpgradeIfRecorded(newIntent, rec, false, &out, func(string, string) { calls++ }) || calls != 0 {
			t.Fatalf("expected new nonce not to skip or re-report for %s", phase)
		}
	}
}
