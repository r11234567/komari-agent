//go:build linux

package hostcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallShTimerProbeWorksUnderPipefailWithRealHostBinary(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	tmp := t.TempDir()
	hostBin := filepath.Join(tmp, "komari-host")
	cmd := exec.Command("go", "build", "-o", hostBin, "../../cmd/komari-host")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build komari-host failed: %v\n%s", err, out)
	}

	// Extract the exact timer-enable block from install.sh so regressions fail immediately.
	scriptBytes, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	script := string(scriptBytes)
	startMarker := `    if [ "$register_only" != true ] && [ -f "$trust_path" ]; then`
	endMarker := `    log_success "$install_mode complete:`
	startIdx := strings.Index(script, startMarker)
	endIdx := strings.Index(script, endMarker)
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("could not locate timer-enable block in install.sh (start=%d end=%d)", startIdx, endIdx)
	}
	block := script[startIdx:endIdx]

	// Wrap the extracted block with real bash -Ee -o pipefail.
	// Use a wrapper script to detect whether renew-panel-trust --enable-timer is actually invoked
	// (while delegating --help directly to the REAL compiled komari-host binary!).
	calledMarker := filepath.Join(tmp, "enable-timer-called")
	wrapper := filepath.Join(tmp, "komari-host-wrapper")
	wrapperSrc := "#!/usr/bin/env bash\n" +
		"if [[ \"$*\" == *\"--enable-timer\"* ]]; then\n" +
		"  echo \"$*\" > \"" + calledMarker + "\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"exec \"" + hostBin + "\" \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(wrapperSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	trustFile := filepath.Join(tmp, "agent.trust.json")
	if err := os.WriteFile(trustFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := "set -Ee -o pipefail\n" +
		"log_warning() { echo \"WARN: $*\"; }\n" +
		"register_only=false\n" +
		"trust_path=\"" + trustFile + "\"\n" +
		"host_path=\"" + wrapper + "\"\n" +
		"installed_manifest=\"/etc/komari/services/komari-agent.json\"\n" +
		block
	out, err := exec.Command("bash", "-c", runner).CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh timer block failed under pipefail: %v\n%s", err, out)
	}
	got, err := os.ReadFile(calledMarker)
	if err != nil {
		t.Fatalf("install.sh did NOT invoke --enable-timer under pipefail with real komari-host binary (output=%q)", string(out))
	}
	if !strings.Contains(string(got), "renew-panel-trust --manifest /etc/komari/services/komari-agent.json --enable-timer") {
		t.Fatalf("unexpected --enable-timer invocation: %q", string(got))
	}
}
