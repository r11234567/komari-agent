package terminal

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApprovedSessionScopeRemovesDetachedChild(t *testing.T) {
	if os.Getenv("KOMARI_TEST_TERMINAL_SCOPE") != "1" {
		t.Skip("requires isolated systemd service")
	}
	marker := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command("sh", "-c", "setsid sleep 30 >/dev/null 2>&1 & echo $! > \"$1\"; wait", "session", marker)
	scope := prepareSessionScope(cmd)
	if scope == nil {
		t.Fatal("dedicated scope unavailable")
	}
	if err := cmd.Start(); err != nil {
		scope.close()
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for i := 0; i < 100; i++ {
		raw, _ := os.ReadFile(marker)
		pid := strings.TrimSpace(string(raw))
		if pid != "" {
			status, err := os.ReadFile("/proc/" + pid + "/cgroup")
			if err == nil && strings.Contains(string(status), filepath.Base(scope.dir)) {
				scope.close()
				if _, err = os.Stat(scope.dir); !os.IsNotExist(err) {
					t.Fatal("session scope not removed", err)
				}
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	scope.close()
	t.Fatal("detached child did not enter the dedicated scope")
}
