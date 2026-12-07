//go:build linux

package pluginprobe

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

func TestHostToolFeaturesIncludesExecTiers(t *testing.T) {
	features := HostToolFeatures()
	for _, want := range []string{SandboxExecHostToolFeature, SandboxEgressHostToolFeature, HostExecHostToolFeature} {
		if !strings.Contains(features, want) {
			t.Fatalf("HostToolFeatures() missing %q: %s", want, features)
		}
	}
	if !IsSandboxCommand(SandboxExecCommand) || !IsSandboxCommand(SandboxExecNetCommand) {
		t.Fatal("sandbox.exec commands not registered in IsSandboxCommand")
	}
	if IsSandboxCommand("") {
		t.Fatal("empty command must not be treated as sandbox command")
	}
}

func TestSandboxExecMountsReadOnlyViewsAndNeverSensitivePaths(t *testing.T) {
	mounts := sandboxExecMounts("", nil)
	if !slices.Contains(mounts, "--tmpfs") || !slices.Contains(mounts, "/tmp") {
		t.Fatalf("expected isolated /tmp tmpfs in mounts: %v", mounts)
	}
	if idx := slices.Index(mounts, "PATH"); idx < 0 || idx+1 >= len(mounts) || !strings.Contains(mounts[idx+1], "/tmp/.local/bin") {
		t.Fatalf("expected /tmp/.local/bin in sandbox PATH: %v", mounts)
	}
	for _, forbidden := range []string{"/root", "/home", "/etc/shadow", "/etc/komari", "/var/lib/komari", "/var/lib/komari-host", "/run/komari"} {
		if slices.Contains(mounts, forbidden) {
			t.Fatalf("sandboxExecMounts unexpectedly exposed sensitive path %q: %v", forbidden, mounts)
		}
	}
}

func TestExecOutputCaptureBoundsAndValidatesUTF8(t *testing.T) {
	capture := newExecOutputCapture(pluginjob.MaxExecOutputBytes)
	big := strings.Repeat("a", pluginjob.MaxExecOutputBytes+128)
	if _, err := capture.stdoutWriter().Write([]byte(big)); err != nil {
		t.Fatal(err)
	}
	if _, err := capture.stderrWriter().Write([]byte{0xff, 0xfe, 'x'}); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, truncated := capture.finalize()
	if !truncated {
		t.Fatal("expected output truncation")
	}
	if len(stdout)+len(stderr) > pluginjob.MaxExecOutputBytes {
		t.Fatalf("captured output exceeded limit: %d > %d", len(stdout)+len(stderr), pluginjob.MaxExecOutputBytes)
	}
}

func TestSandboxExecHTTPProxyRejectsNonHTTPPlaintextAndDecodeTimedOut(t *testing.T) {
	// Plaintext proxy branch must reject https:// URLs (HTTPS requires CONNECT).
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	go serveSandboxHTTPProxy(t.Context(), serverConn, bufio.NewReader(serverConn), 0, nil)
	if _, err := io.WriteString(clientConn, "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := bufio.NewReader(clientConn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp, "400 Bad Request") {
		t.Fatalf("expected 400 Bad Request for non-CONNECT https URL, got %q", resp)
	}

	res, err := decodeSandboxExecOutput([]byte(`{"exit_code":124,"stdout":"partial","stderr":"timeout","truncated":false,"timed_out":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.ExitCode != 124 || res.Stdout != "partial" {
		t.Fatalf("unexpected decoded result: %+v", res)
	}

	if _, err := sandboxExportMounts([]string{"ipqa"}, map[string]string{}); err == nil {
		t.Fatal("expected error for unconfigured export")
	}
	if _, err := sandboxExportMounts([]string{"../bad"}, map[string]string{"../bad": "/tmp"}); err == nil {
		t.Fatal("expected error for invalid export name")
	}
	if SandboxExecChildFlag != "--sandbox-exec-child" || SandboxExecNetRunnerFlag != "--sandbox-exec-net-runner" {
		t.Fatalf("unexpected flags: %q %q", SandboxExecChildFlag, SandboxExecNetRunnerFlag)
	}
	if err := ExecSandboxChild(""); err == nil {
		t.Fatal("expected empty sandbox child command to be rejected")
	}
}

func TestSandboxGuardrailsPortsBudgetsScratchAndFsize(t *testing.T) {
	if sandboxExecRlimitFsize < 64<<20 {
		t.Fatalf("sandboxExecRlimitFsize too small for MediaUnlockTest: %d", sandboxExecRlimitFsize)
	}
	if !isAllowedEgressPort(80) || !isAllowedEgressPort(443) {
		t.Fatal("ports 80 and 443 must be allowed")
	}
	for _, blocked := range []uint16{22, 25, 3333, 4444, 8080} {
		if isAllowedEgressPort(blocked) {
			t.Fatalf("unexpectedly allowed egress port %d", blocked)
		}
	}
	v4 := netip.MustParseAddr("1.1.1.1")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	if !matchesEgressFamily(v4, 4) || matchesEgressFamily(v6, 4) {
		t.Fatal("IPv4 family filter mismatch")
	}
	if !matchesEgressFamily(v6, 6) || matchesEgressFamily(v4, 6) {
		t.Fatal("IPv6 family filter mismatch")
	}

	budget := &sandboxEgressBudget{runUsed: &atomic.Int64{}}
	if !budget.consume(sandboxExecRunEgressMax) {
		t.Fatal("expected exact run egress budget to succeed")
	}
	if budget.consume(1) {
		t.Fatal("expected exceeding run egress budget to fail")
	}

	dir := t.TempDir()
	oldFile := filepath.Join(dir, "old.bin")
	newFile := filepath.Join(dir, "new.bin")
	if err := os.WriteFile(oldFile, make([]byte, 2048), 0600); err != nil {
		t.Fatal(err)
	}
	// Backdate mtime to >30 days ago (simulates tar -xzf / curl -R); fresh ctime must keep it alive.
	past := time.Now().Add(-30 * 24 * time.Hour)
	_ = os.Chtimes(oldFile, past, past)
	if err := os.WriteFile(newFile, make([]byte, 2048), 0600); err != nil {
		t.Fatal(err)
	}
	enforceScratchBudget(dir, 4096)
	if _, err := os.Stat(oldFile); err != nil {
		t.Fatalf("expected backdated mtime with fresh ctime to survive age check: %v", err)
	}
	enforceScratchBudget(dir, 2048)
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatal("expected oldest scratch file to be evicted once exceeding maxBytes")
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Fatal("expected newest scratch file to remain")
	}
}

func TestSandboxEnvPreservationHTTPUploadBudgetAndPluginIdentity(t *testing.T) {
	kept := preservedSandboxEnv([]string{
		"PATH=/bad",
		"IPQA_DIR=/exports/ipqa",
		"KOMARI_EXPORT_IPQA=/exports/ipqa",
		"SECRET_TOKEN=abc",
	})
	wantKept := []string{"IPQA_DIR=/exports/ipqa", "KOMARI_EXPORT_IPQA=/exports/ipqa"}
	if !slices.Equal(kept, wantKept) {
		t.Fatalf("preservedSandboxEnv mismatch: got %v want %v", kept, wantKept)
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	bareBudget := &sandboxEgressBudget{runUsed: &atomic.Int64{}}
	if err := writeHTTPProxyRequest(&out, req, bareBudget); err != nil {
		t.Fatalf("bare host proxy write failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "GET / HTTP/1.1\r\n") {
		t.Fatalf("expected normalized bare path request line, got %q", out.String())
	}

	postReq, err := http.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader(strings.Repeat("x", 1024)))
	if err != nil {
		t.Fatal(err)
	}
	tightBudget := &sandboxEgressBudget{runUsed: &atomic.Int64{}}
	tightBudget.runUsed.Store(sandboxExecRunEgressMax - 64)
	if err := writeHTTPProxyRequest(&bytes.Buffer{}, postReq, tightBudget); err == nil {
		t.Fatal("expected plaintext HTTP upload exceeding egress budget to fail")
	}

	if _, err := RunSandboxExec(t.Context(), nil, "", &pluginjobv1.SandboxExecRequest{Command: "id"}, false, nil); err == nil {
		t.Fatal("expected RunSandboxExec with empty pluginID to fail closed")
	}
}
