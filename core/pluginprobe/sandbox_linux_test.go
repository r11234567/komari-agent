package pluginprobe

import (
	"slices"
	"testing"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

func TestSandboxBwrapArgsCapabilityDropInRootFallback(t *testing.T) {
	normal := sandboxBwrapArgs("/usr/lib/komari/komari-host", CheckCommand, cpuMounts, false)
	if !slices.Contains(normal, "--unshare-user") || !slices.Contains(normal, "--cap-drop") {
		t.Fatalf("expected standard sandbox args with userns and cap-drop, got %v", normal)
	}

	fallback := sandboxBwrapArgs("/usr/lib/komari/komari-host", CheckCommand, cpuMounts, true)
	if slices.Contains(fallback, "--unshare-user") {
		t.Fatalf("rootFallback must omit --unshare-user, got %v", fallback)
	}
	capDrop := slices.Index(fallback, "--cap-drop")
	if capDrop < 0 || capDrop+1 >= len(fallback) || fallback[capDrop+1] != "ALL" {
		t.Fatalf("rootFallback must drop all capabilities first, got %v", fallback)
	}
	for _, required := range []string{"CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"} {
		if !slices.Contains(fallback, required) {
			t.Fatalf("rootFallback must explicitly retain only %s before dropping to nobody, got %v", required, fallback)
		}
	}
	if slices.Contains(fallback, "CAP_SYS_ADMIN") || slices.Contains(fallback, "CAP_NET_ADMIN") {
		t.Fatalf("rootFallback unexpectedly retained privileged cap in %v", fallback)
	}
}

func TestProbeCapabilitiesMatchesLegacyHelpers(t *testing.T) {
	snap := ProbeCapabilities(t.Context(), nil)
	avail, _, _, _, _, _, _ := AvailabilityWithDiagnostics(t.Context(), nil)
	if snap.Availability != avail {
		t.Fatalf("ProbeCapabilities availability = %v, want %v", snap.Availability, avail)
	}
	if snap.Availability == pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED && snap.Flags.SupportsHostExec {
		t.Fatal("root-required snapshot must not report host.exec support")
	}
	if snap.SupportsPreparePlugin {
		t.Fatal("nil manifest must not report prepare-plugin support")
	}
}
