//go:build linux

package pluginprobe

import (
	"bufio"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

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
	mounts := sandboxExecMounts()
	if !slices.Contains(mounts, "--tmpfs") || !slices.Contains(mounts, "/tmp") {
		t.Fatalf("expected isolated /tmp tmpfs in mounts: %v", mounts)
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
	go serveSandboxHTTPProxy(t.Context(), serverConn, bufio.NewReader(serverConn))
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
	if SandboxExecChildFlag != "--sandbox-exec-child" {
		t.Fatalf("unexpected child flag: %q", SandboxExecChildFlag)
	}
	if err := ExecSandboxChild(""); err == nil {
		t.Fatal("expected empty sandbox child command to be rejected")
	}
}
