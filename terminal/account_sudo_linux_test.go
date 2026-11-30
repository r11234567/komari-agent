package terminal

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/privileged"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
)

func TestWebSSHSudoFollowsRootApproval(t *testing.T) {
	target := os.Getenv("KOMARI_TERMINAL_TEST_USER")
	if target == "" {
		t.Skip("requires disposable login account with sudo permission for /usr/bin/id -u")
	}
	account, err := user.Lookup(target)
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 || account.Uid == "0" {
		t.Fatal("requires root Agent and a non-root login account")
	}
	t.Setenv("KOMARI_WORKSPACE_USERS", target)
	base := privileged.Settings{
		RequiredPrivilegeMode: reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_ROOT,
		RemoteControlEnabled:  true,
		WebSSHEnabled:         true,
	}
	previous := privileged.ActiveStore()
	t.Cleanup(func() { privileged.SetActive(previous) })
	installState := func(root bool) *privileged.Store {
		t.Helper()
		settings := base
		settings.RootExecutionAllowed = root
		path := filepath.Join(t.TempDir(), "privileged.json")
		state, err := json.Marshal(privileged.State{AppliedRevision: 1, Active: settings})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, state, 0600); err != nil {
			t.Fatal(err)
		}
		store, err := privileged.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		privileged.SetActive(store)
		return store
	}
	checkPTY := func(want string) *Session {
		t.Helper()
		session, err := OpenSessionAs(80, 24, target, "", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		// Split the marker so the terminal echo cannot match it. Check the
		// selected UID and test actual setuid sudo in the same shell.
		command := "uid=$(id -u); nnp=$(awk '/^NoNewPrivs:/ {print $2}' /proc/$$/status); "
		command += "out=$(sudo -n /usr/bin/id -u 2>/dev/null); status=$?; "
		command += "printf '__SUDO_%s=%s:%s:%s:%s\\n' CHECK \"$uid\" \"$nnp\" \"$status\" \"$out\"\n"
		if _, err = session.Write([]byte(command)); err != nil {
			t.Fatal(err)
		}
		result := make(chan string, 1)
		go func() {
			var transcript strings.Builder
			buffer := make([]byte, 4096)
			for transcript.Len() < 64<<10 {
				n, err := session.Read(buffer)
				transcript.Write(buffer[:n])
				if output := transcript.String(); strings.Contains(output, "__SUDO_CHECK=") && strings.Contains(strings.SplitN(output, "__SUDO_CHECK=", 2)[1], "\n") {
					break
				}
				if err != nil {
					break
				}
			}
			result <- transcript.String()
		}()
		select {
		case output := <-result:
			if !strings.Contains(output, "__SUDO_CHECK="+want+"\r\n") {
				t.Fatalf("want UID:NoNewPrivs:sudo status:output %q, got %q", want, output)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("WebSSH sudo checkpoint did not produce output")
		}
		return session
	}

	installState(false)
	restricted := checkPTY(account.Uid + ":1:1:")
	_ = restricted.Close()

	store := installState(true)
	approved := checkPTY(account.Uid + ":0:0:0")
	wait := make(chan struct{})
	go func() { _ = approved.Wait(); close(wait) }()
	if err := store.RecordPending(&configv1.PrivilegedRevision{Revision: 2, Privileged: base.Proto()}); err != nil {
		t.Fatal(err)
	}
	if _, err := approved.Write([]byte("true\n")); err == nil {
		t.Fatal("root approval was withdrawn but WebSSH input was accepted")
	}
	select {
	case <-wait:
	case <-time.After(8 * time.Second):
		t.Fatal("idle WebSSH PTY stayed open after root approval was withdrawn")
	}
}
