//go:build linux

package pluginprobe

import (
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
