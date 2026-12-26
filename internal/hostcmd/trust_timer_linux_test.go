//go:build linux

package hostcmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/hostops"
)

func TestEnableTimerAfterTrustPin(t *testing.T) {
	orig := enableTrustTimerAfterPinFn
	t.Cleanup(func() { enableTrustTimerAfterPinFn = orig })

	calls := 0
	var retErr error
	enableTrustTimerAfterPinFn = func(*hostops.Manifest) error {
		calls++
		return retErr
	}

	// Non-systemd manifest must not attempt timer setup.
	var out bytes.Buffer
	if ok := enableTimerAfterTrustPin(&hostops.Manifest{ServiceName: "komari-agent", InitSystem: "openrc"}, &out); ok || calls != 0 {
		t.Fatalf("expected non-systemd skip, ok=%v calls=%d", ok, calls)
	}

	// Systemd manifest enables timer cleanly.
	out.Reset()
	if ok := enableTimerAfterTrustPin(&hostops.Manifest{ServiceName: "komari-agent", InitSystem: "systemd"}, &out); !ok || calls != 1 {
		t.Fatalf("expected systemd enable success, ok=%v calls=%d out=%q", ok, calls, out.String())
	}

	// Timer error warns without panicking or failing caller.
	retErr = errors.New("systemctl failed")
	out.Reset()
	if ok := enableTimerAfterTrustPin(&hostops.Manifest{ServiceName: "komari-agent", InitSystem: "systemd"}, &out); ok || calls != 2 || !strings.Contains(out.String(), "Warning:") {
		t.Fatalf("expected warning on timer error, ok=%v calls=%d out=%q", ok, calls, out.String())
	}
}
