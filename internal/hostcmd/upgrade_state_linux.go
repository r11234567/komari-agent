//go:build linux

package hostcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/rescue"
)

// Compatible with the original Snapshot journal. Backups always describe the
// pre-upgrade installation, even after a newer signed release retries recovery.
type softwareUpgrade struct {
	Phase           string        `json:"phase"`
	Version         string        `json:"version"`
	Manifest        string        `json:"manifest"`
	Paths           []string      `json:"paths"`
	Modes           []os.FileMode `json:"modes"`
	Active          []bool        `json:"active"`
	At              time.Time     `json:"at"`
	PreviousAttempt string        `json:"previous_attempt,omitempty"`
}

func upgradePaths(m *hostops.Manifest) []string {
	return []string{m.Executable, m.HostTool, helperBinary(m), helperConfig(m)}
}

func noPendingHostTransaction(m *hostops.Manifest) error {
	if _, err := os.Lstat(filepath.Join(journalDir(m), "pq-migration.json")); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return fmt.Errorf("post-quantum migration is pending; run komari-host migrate-pq --manifest %s to resume", m.ManifestPath)
	}
	return noPendingPrivilegeTransaction(m)
}

func noPendingPrivilegeTransaction(m *hostops.Manifest) error {
	path := filepath.Join(journalDir(m), "transaction.json")
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		if err != nil {
			return err
		}
		return fmt.Errorf("host authorization transaction is pending; reconcile with %s or restore with %s before upgrading; no installed files changed", hostRecoveryCommand(m, "resume"), hostRecoveryCommand(m, "restore"))
	}
	return nil
}

func pendingSoftwareUpgrade(m *hostops.Manifest) (*softwareUpgrade, string, error) {
	paths, err := filepath.Glob(filepath.Join(journalDir(m), "upgrade-*", "upgrade.json"))
	if err != nil {
		return nil, "", err
	}
	var pending *softwareUpgrade
	var backup string
	for _, path := range paths {
		var state softwareUpgrade
		if err := hostops.ReadJSON(path, &state, true); err != nil {
			return nil, "", err
		}
		if state.Phase == "completed" || state.Phase == "restored" {
			continue
		}
		if err := validateUpgradeJournal(m, &state); err != nil {
			return nil, "", fmt.Errorf("unsafe pending upgrade %s: %w", path, err)
		}
		if pending != nil {
			return nil, "", errors.New("multiple pending software upgrades; review protected backups locally before further changes")
		}
		pending, backup = &state, filepath.Dir(path)
	}
	return pending, backup, nil
}

func validateUpgradeJournal(m *hostops.Manifest, s *softwareUpgrade) error {
	switch s.Phase {
	case "prepared", "replacing", "restore_failed":
	default:
		return fmt.Errorf("unknown upgrade phase %q", s.Phase)
	}
	rescuePaths := upgradePaths(m)
	nonRescuePaths := []string{m.Executable, m.HostTool}
	switch {
	case slices.Equal(s.Paths, rescuePaths) && len(s.Modes) == 4 && len(s.Active) == 2:
		for i, mode := range s.Modes {
			if mode & ^os.FileMode(0o777) != 0 || mode&0o022 != 0 || mode&0o400 == 0 || (i < 3 && mode&0o111 == 0) || (i == 3 && mode&0o077 != 0) {
				return errors.New("journal contains unsafe backup permissions")
			}
		}
	case slices.Equal(s.Paths, nonRescuePaths) && len(s.Modes) == 2 && len(s.Active) == 1:
		for _, mode := range s.Modes {
			if mode & ^os.FileMode(0o777) != 0 || mode&0o022 != 0 || mode&0o400 == 0 || mode&0o111 == 0 {
				return errors.New("journal contains unsafe backup permissions")
			}
		}
	default:
		return errors.New("journal does not bind this installation's manifest, paths, modes and service states")
	}
	if s.Manifest != m.ManifestPath {
		return errors.New("journal does not bind this installation's manifest, paths, modes and service states")
	}
	return nil
}

func copyAndVerifyELF(r io.Reader, dstPath string, maxBytes int64) (sha256Hex string, err error) {
	if err := os.Remove(dstPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(dstPath)
		}
	}()
	h := sha256.New()
	var header [4]byte
	headerLen := 0
	buf := make([]byte, 32<<10)
	var total int64
	lr := io.LimitReader(r, maxBytes+1)
	for {
		n, readErr := lr.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				err = errors.New("artifact exceeds size limit")
				return "", err
			}
			if headerLen < len(header) {
				headerLen += copy(header[headerLen:], buf[:n])
			}
			chunk := buf[:n]
			if _, wErr := f.Write(chunk); wErr != nil {
				err = wErr
				return "", err
			}
			_, _ = h.Write(chunk)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			err = readErr
			return "", err
		}
	}
	if headerLen < 4 || string(header[:]) != "\x7fELF" {
		err = errors.New("Linux ELF executable required")
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func stageVerifiedELFFile(srcPath, dstPath string, maxBytes int64) (string, error) {
	if err := hostops.TrustedPath(srcPath); err != nil {
		return "", err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return "", errors.New("invalid binary size or type")
	}
	return copyAndVerifyELF(src, dstPath, maxBytes)
}

func verifyUpgradeBackups(m *hostops.Manifest, s *softwareUpgrade, dir string) ([]string, error) {
	if err := validateUpgradeJournal(m, s); err != nil {
		return nil, err
	}
	execCount := len(s.Paths)
	if execCount == 4 {
		execCount = 3
	}
	backupPaths := make([]string, len(s.Paths))
	for i := range backupPaths {
		path := filepath.Join(dir, strconv.Itoa(i))
		if err := hostops.TrustedPath(path); err != nil {
			return nil, err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 256<<20 {
			return nil, fmt.Errorf("invalid protected upgrade backup: %s", path)
		}
		if i < execCount {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			var header [4]byte
			_, err = io.ReadFull(f, header[:])
			_ = f.Close()
			if err != nil || string(header[:]) != "\x7fELF" {
				return nil, fmt.Errorf("protected executable backup is not an ELF: %s", path)
			}
		}
		backupPaths[i] = path
	}
	return backupPaths, nil
}

func validateUpgradeConfig(m *hostops.Manifest, t *hostops.Trust, cfg rescue.Config) error {
	helperManifest, err := resolveManifest(cfg.HostManifest)
	if err != nil {
		return fmt.Errorf("installed rescue manifest: %w", err)
	}
	helperManifest.ManifestPath = m.ManifestPath
	if *helperManifest != *m || cfg.CredentialsFile != m.CredentialsFile || cfg.AgentID != t.AgentID ||
		(t.AgentCAFile == "" && t.AgentPinFile == "" && t.AgentPanelKey == "" && cfg.Endpoint != t.Endpoint) || cfg.Action.ServiceName != m.ServiceName || cfg.Action.AgentPath != m.Executable {
		return errors.New("installed rescue configuration belongs to a different installation")
	}
	return nil
}

// Read-only compatibility/transaction gate called on the staged target Host,
// before an old installed Host or installer can modify any installed program.
func checkUpgrade(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check-upgrade", flag.ContinueOnError)
	fs.SetOutput(out)
	manifest := fs.String("manifest", "", "installed service manifest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected preflight arguments")
	}
	if err := requireRoot(); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err := resolveManifest(*manifest)
	if err != nil {
		return err
	}
	if err = noPendingHostTransaction(m); err != nil {
		return err
	}
	p, err := hostops.ReadPolicy(m)
	if err != nil {
		return err
	}
	pending, backup, err := pendingSoftwareUpgrade(m)
	if err != nil {
		return err
	}
	if pending != nil {
		if err := pendingUpgradeMatchesPolicy(pending, p.HelperInstalled); err != nil {
			return err
		}
		if _, err = verifyUpgradeBackups(m, pending, backup); err != nil {
			return fmt.Errorf("pending upgrade backups incomplete; no installed files changed: %w", err)
		}
		fmt.Fprintf(out, "Pending software upgrade phase=%s; the verified coordinated target will recover from protected backups=%s\n", pending.Phase, backup)
	}
	_, err = fmt.Fprintln(out, "Upgrade preflight passed; software updates do not approve pending privileged configuration.")
	return err
}

func pendingUpgradeMatchesPolicy(pending *softwareUpgrade, helperInstalled bool) error {
	if pending == nil {
		return nil
	}
	if len(pending.Paths) == 4 && !helperInstalled {
		return errors.New("pending rescue upgrade conflicts with current installation policy; restore the host transaction first")
	}
	if len(pending.Paths) == 2 && helperInstalled {
		return errors.New("pending non-rescue upgrade conflicts with current installation policy; restore the host transaction first")
	}
	return nil
}

func pendingUpgradeRejectionMessage(state *softwareUpgrade, backup string) string {
	if len(state.Paths) == 2 {
		return fmt.Sprintf("software upgrade interrupted (phase=%s); rerun komari-host sync-panel-upgrade or reinstall to recover %s before applying host changes", state.Phase, backup)
	}
	return fmt.Sprintf("software upgrade interrupted (phase=%s); rerun the current Linux installer with a signed rescue-capable release to recover %s before applying host changes", state.Phase, backup)
}

func rejectPendingSoftwareUpgrade(m *hostops.Manifest) error {
	state, backup, err := pendingSoftwareUpgrade(m)
	if err != nil {
		return err
	}
	if state != nil {
		return errors.New(pendingUpgradeRejectionMessage(state, backup))
	}
	return nil
}

func upgradeServiceActive(unit string, helper bool) (bool, error) {
	value, err := systemctl("show", unit, "--property=ActiveState", "--value")
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(value) {
	case "active":
		return true, nil
	case "inactive", "failed":
		return false, nil
	case "activating":
		if helper {
			sub, err := systemctl("show", unit, "--property=SubState", "--value")
			if err != nil {
				return false, err
			}
			if strings.TrimSpace(sub) == "auto-restart" {
				return true, nil
			}
		}
	}
	return false, fmt.Errorf("service %s is transitioning; retry after it settles", unit)
}

const agentConnectedMarkerName = "panel-connected.json"

type agentConnectedMarker struct {
	PID         int    `json:"pid"`
	StartupID   string `json:"startup_id"`
	Version     string `json:"version"`
	ConnectedAt string `json:"connected_at"`
}

func agentConnectedMarkerPath(m *hostops.Manifest) string {
	if m == nil || strings.TrimSpace(m.RuntimeStateFile) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.RuntimeStateFile), agentConnectedMarkerName)
}

var (
	journalDirFn         = journalDir
	readUpgradeJournalFn = func(path string, dst any) error { return hostops.ReadJSON(path, dst, true) }
	liveServicePIDExeFn  = func(m *hostops.Manifest) (int, string, error) {
		o, err := observe(m.ServiceName)
		if err != nil {
			return 0, "", err
		}
		pid, err := strconv.Atoi(strings.TrimSpace(o.MainPID))
		if err != nil || pid <= 0 {
			return 0, "", fmt.Errorf("service %s is not running (MainPID=%q)", m.ServiceName, o.MainPID)
		}
		exe, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
		if err != nil {
			return 0, "", err
		}
		return pid, exe, nil
	}
	refreshTimerViaInstalledHostFn = func(m *hostops.Manifest, out io.Writer) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, m.HostTool, "renew-panel-trust", "--manifest", m.ManifestPath, "--enable-timer")
		if out != nil {
			cmd.Stdout = out
			cmd.Stderr = out
		}
		return cmd.Run()
	}
)

func readAgentConnectedMarker(path string) (agentConnectedMarker, time.Time, error) {
	var marker agentConnectedMarker
	if path == "" {
		return marker, time.Time{}, errors.New("missing agent connected marker path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return marker, time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 4<<10 {
		return marker, time.Time{}, errors.New("invalid agent connected marker file type or size")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return marker, time.Time{}, err
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return marker, time.Time{}, err
	}
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(marker.ConnectedAt))
	if err != nil {
		return marker, time.Time{}, fmt.Errorf("invalid connected_at timestamp: %w", err)
	}
	return marker, ts, nil
}

// verifyAgentHealthyAndConnected confirms that the live systemd service PID is
// executing the expected binary and has successfully submitted a report to the
// panel (at or after minConnectedAt when non-zero).
func verifyAgentHealthyAndConnected(ctx context.Context, m *hostops.Manifest, minConnectedAt time.Time, waitBudget time.Duration) error {
	deadline := time.Now().Add(waitBudget)
	markerPath := agentConnectedMarkerPath(m)
	var lastErr error
	for {
		pid, exe, err := liveServicePIDExeFn(m)
		if err != nil {
			lastErr = err
		} else if exe != m.Executable {
			lastErr = fmt.Errorf("service %s executable %q does not match %q", m.ServiceName, exe, m.Executable)
		} else {
			marker, connectedAt, mErr := readAgentConnectedMarker(markerPath)
			if mErr != nil {
				lastErr = mErr
			} else if marker.PID != pid {
				lastErr = fmt.Errorf("agent connected marker pid=%d does not match live MainPID=%d", marker.PID, pid)
			} else if !minConnectedAt.IsZero() && connectedAt.Before(minConnectedAt) {
				lastErr = fmt.Errorf("agent connected marker (%s) predates upgrade start (%s)", connectedAt.Format(time.RFC3339), minConnectedAt.Format(time.RFC3339))
			} else {
				return nil
			}
		}
		if waitBudget <= 0 || !time.Now().Before(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return lastErr
			}
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// pruneAllCompletedUpgradeBackups removes every completed or restored
// upgrade-* backup directory while strictly preserving pending (prepared,
// replacing, restore_failed) or unreadable transaction journals.
func pruneAllCompletedUpgradeBackups(m *hostops.Manifest, out io.Writer) (int, error) {
	paths, err := filepath.Glob(filepath.Join(journalDirFn(m), "upgrade-*", "upgrade.json"))
	if err != nil {
		return 0, err
	}
	removed := 0
	var errs []error
	for _, path := range paths {
		var state softwareUpgrade
		if err := readUpgradeJournalFn(path, &state); err != nil {
			// Never delete an unreadable or untrusted journal automatically.
			continue
		}
		if state.Phase != "completed" && state.Phase != "restored" {
			continue
		}
		dir := filepath.Dir(path)
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", dir, rmErr))
			continue
		}
		removed++
	}
	if removed > 0 && out != nil {
		fmt.Fprintf(out, "Cleaned %d completed/restored upgrade backup directorie(s).\n", removed)
	}
	return removed, errors.Join(errs...)
}

func hasCompletedUpgradeBackups(m *hostops.Manifest) bool {
	paths, err := filepath.Glob(filepath.Join(journalDirFn(m), "upgrade-*", "upgrade.json"))
	if err != nil {
		return false
	}
	for _, path := range paths {
		var state softwareUpgrade
		if err := readUpgradeJournalFn(path, &state); err != nil {
			continue
		}
		if state.Phase == "completed" || state.Phase == "restored" {
			return true
		}
	}
	return false
}
