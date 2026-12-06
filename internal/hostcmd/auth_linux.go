//go:build linux

package hostcmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"golang.org/x/sys/unix"
)

const (
	localAuthPAM            = "PAM:komari-host:authenticate+acct_mgmt"
	localAuthInteractiveTTY = "TTY:interactive-confirmation-code"
)

func installPAM() error {
	if err := hostops.TrustedPath("/etc/pam.d"); err != nil {
		return err
	}
	if b, err := os.ReadFile(hostops.KomariHostPAMPath); err == nil {
		if !hostops.ValidKomariHostPAMProfile(string(b)) {
			return errors.New("existing komari-host PAM profile differs; review it locally before replacing")
		}
		return hostops.TrustedPath(hostops.KomariHostPAMPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	return hostops.AtomicWrite(hostops.KomariHostPAMPath, []byte(hostops.KomariHostPAMProfile), 0o644)
}

func authenticationReady() error {
	if err := hostops.TrustedPath("/usr/bin/pamtester"); err != nil {
		return errors.New("install the distribution pamtester package before host apply")
	}
	if err := hostops.TrustedPath(hostops.KomariHostPAMPath); err != nil {
		return err
	}
	b, err := os.ReadFile(hostops.KomariHostPAMPath)
	if err != nil {
		return err
	}
	if !hostops.ValidKomariHostPAMProfile(string(b)) {
		return errors.New("komari-host PAM profile must require pam_unix authenticate and account checks")
	}
	return nil
}

func hasAgentCgroup(cgroup string, serviceNames ...string) bool {
	for _, line := range strings.Split(cgroup, "\n") {
		if strings.Contains(line, "komari-agent.service") || strings.Contains(line, "/komari-agent") {
			return true
		}
		for _, svc := range serviceNames {
			svc = strings.TrimSpace(svc)
			if svc == "" {
				continue
			}
			if strings.Contains(line, svc+".service") ||
				strings.Contains(line, svc+"-rescue.service") ||
				strings.Contains(line, "/"+svc) {
				return true
			}
		}
	}
	return false
}

func isAgentProcessName(name string, extraNames ...string) bool {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "komari-agent" || base == "komari-agent-rescue" {
		return true
	}
	for _, candidate := range extraNames {
		candidate = filepath.Base(strings.TrimSpace(candidate))
		if candidate != "" && base == candidate {
			return true
		}
	}
	return false
}

func ensureOutsideAgentProcessTree(m *hostops.Manifest) error {
	var serviceNames, exeNames []string
	if m != nil {
		if m.ServiceName != "" {
			serviceNames = append(serviceNames, m.ServiceName)
		}
		if m.Executable != "" {
			exeNames = append(exeNames, filepath.Base(m.Executable))
		}
	}
	if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil && hasAgentCgroup(string(raw), serviceNames...) {
		return errors.New("host approval cannot run from the komari-agent service cgroup")
	}
	pid := os.Getppid()
	for depth := 0; pid > 1 && depth < 32; depth++ {
		base := fmt.Sprintf("/proc/%d", pid)
		if comm, err := os.ReadFile(base + "/comm"); err == nil && isAgentProcessName(string(comm), exeNames...) {
			return errors.New("host approval cannot run inside the komari-agent process tree")
		}
		if exe, err := os.Readlink(base + "/exe"); err == nil && isAgentProcessName(exe, exeNames...) {
			return errors.New("host approval cannot run inside the komari-agent process tree")
		}
		stat, err := os.ReadFile(base + "/stat")
		if err != nil {
			break
		}
		_, afterName, ok := strings.Cut(string(stat), ") ")
		if !ok {
			break
		}
		fields := strings.Fields(afterName)
		if len(fields) < 2 {
			break
		}
		next, err := strconv.Atoi(fields[1])
		if err != nil || next <= 1 || next == pid {
			break
		}
		pid = next
	}
	return nil
}

func isShadowPasswordLocked(shadowContent, account string) bool {
	prefix := account + ":"
	for _, line := range strings.Split(shadowContent, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			return true
		}
		hash := strings.TrimSpace(parts[1])
		return hash == "" || hash == "*" || strings.HasPrefix(hash, "!")
	}
	return true
}

func rootPasswordLocked() bool {
	raw, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return false
	}
	return isShadowPasswordLocked(string(raw), "root")
}

func authenticateLocalCredentials() (string, error) {
	requirePAM := os.Getenv("KOMARI_HOST_REQUIRE_PAM") == "1"
	if requirePAM || !rootPasswordLocked() {
		if _, err := authenticateAccount("root"); err != nil {
			return "", err
		}
		return localAuthPAM, nil
	}
	if err := confirmInteractiveTTY(); err != nil {
		return "", err
	}
	return localAuthInteractiveTTY, nil
}

func authenticateSession(m *hostops.Manifest, directSSH bool, allowMultiplexedTTY bool) (string, string, error) {
	if err := ensureOutsideAgentProcessTree(m); err != nil {
		return "", "", err
	}
	var account string
	var err error
	if allowMultiplexedTTY {
		account, err = interactiveOperatorAccount()
	} else {
		account, err = authenticationAccount(directSSH)
	}
	if err != nil {
		return "", "", err
	}
	authMethod, err := authenticateLocalCredentials()
	if err != nil {
		return "", "", err
	}
	if !allowMultiplexedTTY {
		if err := confirmAuthSource(directSSH, account); err != nil {
			return "", "", err
		}
	}
	return account, authMethod, nil
}

func authenticate(directSSH bool) (string, error) {
	account, _, err := authenticateSession(nil, directSSH, false)
	return account, err
}

func authenticateOperator(m *hostops.Manifest) (string, string, error) {
	return authenticateSession(m, false, true)
}

func interactiveOperatorAccount() (string, error) {
	uid, _, err := hostops.InteractiveOperatorUID()
	if err != nil {
		return "", err
	}
	login, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "root", nil
	}
	return login.Username, nil
}

func confirmInteractiveTTY() error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("interactive approval requires a controlling terminal")
	}
	defer tty.Close()
	if _, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS); err != nil {
		return errors.New("interactive approval requires a real terminal device")
	}
	var raw [3]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	code := strings.ToUpper(hex.EncodeToString(raw[:]))
	if _, err := fmt.Fprintf(tty, "\nRoot password is locked (SSH key host). Type confirmation code %s to approve: ", code); err != nil {
		return err
	}
	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(io.LimitReader(tty, 128))
		line, readErr := reader.ReadString('\n')
		if readErr != nil && len(line) == 0 {
			errCh <- readErr
			return
		}
		lineCh <- strings.TrimSpace(line)
	}()
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	select {
	case <-timer.C:
		return errors.New("interactive confirmation timed out")
	case err := <-errCh:
		return fmt.Errorf("failed reading interactive confirmation: %w", err)
	case input := <-lineCh:
		if !strings.EqualFold(input, code) {
			return errors.New("interactive confirmation code mismatch")
		}
		return nil
	}
}

func confirmAuthSource(directSSH bool, account string) error {
	if directSSH || account != "root" {
		current, err := authenticationAccount(true)
		if err != nil || current != account {
			return errors.New("approval requires the same active SSH login after authentication")
		}
	}
	return nil
}

func authenticationAccount(directSSH bool) (string, error) {
	uid, err := hostops.DirectSSHUID()
	if err != nil {
		if directSSH {
			return "", err
		}
		return "root", nil
	}
	login, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", errors.New("SSH login account is unavailable")
	}
	return login.Username, nil
}

func authenticateAccount(account string) (string, error) {
	if err := authenticationReady(); err != nil {
		return "", err
	}
	if !hostops.ValidService(account) {
		return "", errors.New("invalid local authentication account")
	}
	u, err := user.Lookup(account)
	if err != nil {
		return "", err
	}
	if _, err = strconv.Atoi(u.Uid); err != nil {
		return "", err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("fresh local PAM authentication requires a controlling terminal")
	}
	defer tty.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/pamtester", "komari-host", account, "authenticate", "acct_mgmt")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = tty
	cmd.Stdout = tty
	cmd.Stderr = tty
	if err = cmd.Run(); err != nil {
		return "", errors.New("fresh root PAM authentication or account validation failed")
	}
	return account, nil
}
