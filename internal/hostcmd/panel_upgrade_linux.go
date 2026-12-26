//go:build linux

package hostcmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/rescue"
	"github.com/r11234567/komari-proto/signatures"
)

const panelUpgradeAppliedFile = "panel-upgrade-applied.json"

func syncPanelUpgrade(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sync-panel-upgrade", flag.ContinueOnError)
	fs.SetOutput(out)
	manifest := fs.String("manifest", "", "installed service manifest")
	allowDowngrade := fs.Bool("allow-downgrade", false, "allow downgrading to an older signed release version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected sync-panel-upgrade arguments")
	}
	if err := requireRoot(); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	var releaseOnce sync.Once
	releaseLock := func() {
		releaseOnce.Do(unlock)
	}
	defer releaseLock()
	m, err := resolveManifest(*manifest)
	if err != nil {
		return err
	}
	t, err := hostops.ReadTrust(m)
	if err != nil {
		return err
	}
	policy, err := hostops.ReadPolicy(m)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	upgraded, err := syncPanelUpgradeWithContextLocked(ctx, m, t, policy, *allowDowngrade, out)
	if upgraded && err == nil {
		releaseLock()
		if refreshErr := refreshTimerViaInstalledHostFn(m, out); refreshErr != nil {
			fmt.Fprintf(out, "Warning: failed to refresh panel trust timer with upgraded host tool: %v\n", refreshErr)
		}
	}
	return err
}

func fetchPanelUpgradeIntent(ctx context.Context, t *hostops.Trust) (*PanelUpgradeIntent, error) {
	httpClient, err := t.PanelHTTPClient(&http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	})
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(t.Endpoint, "/") + "/api/agent-upgrade/intent?agent_id=" + url.QueryEscape(t.AgentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("panel upgrade intent request returned HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (16<<10)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 16<<10 {
		return nil, errors.New("panel upgrade intent response exceeds size limit")
	}
	var intent PanelUpgradeIntent
	if err := json.Unmarshal(body, &intent); err != nil {
		return nil, fmt.Errorf("invalid panel upgrade intent JSON: %w", err)
	}
	return &intent, nil
}

func readAppliedUpgradeRecord(m *hostops.Manifest) *appliedUpgradeRecord {
	var rec appliedUpgradeRecord
	if err := hostops.ReadJSON(filepath.Join(journalDir(m), panelUpgradeAppliedFile), &rec, true); err == nil {
		return &rec
	}
	return nil
}

func skipTerminalUpgradeIfRecorded(intent PanelUpgradeIntent, terminal *terminalUpgradeRecord, allowDowngrade bool, out io.Writer, report func(phase, message string)) bool {
	if !shouldSkipTerminalUpgrade(intent, terminal, allowDowngrade) {
		return false
	}
	fmt.Fprintf(out, "Skipping panel upgrade nonce %s (%s): previously ended in %s; re-reporting terminal status to panel.\n", intent.Nonce, intent.TargetVersion, terminal.Phase)
	if report != nil {
		report(terminal.Phase, terminal.Message)
	}
	return true
}

func readTerminalUpgradeRecord(m *hostops.Manifest) *terminalUpgradeRecord {
	var rec terminalUpgradeRecord
	if err := hostops.ReadJSON(filepath.Join(journalDir(m), panelUpgradeTerminalFile), &rec, true); err == nil {
		return &rec
	}
	return nil
}

func writeTerminalUpgradeRecord(m *hostops.Manifest, intent PanelUpgradeIntent, phase, message string) {
	if intent.Nonce == "" {
		return
	}
	path := filepath.Join(journalDir(m), panelUpgradeTerminalFile)
	if err := ensureTrustedDir(filepath.Dir(path)); err != nil {
		return
	}
	_ = hostops.WriteJSON(path, terminalUpgradeRecord{
		Nonce:         intent.Nonce,
		TargetVersion: intent.TargetVersion,
		Phase:         phase,
		Message:       truncateStatusMessage(message),
		At:            time.Now().UTC(),
	}, 0o600)
}

func clearTerminalUpgradeRecord(m *hostops.Manifest) {
	_ = os.Remove(filepath.Join(journalDir(m), panelUpgradeTerminalFile))
}

func downloadSignedComponentToFile(ctx context.Context, t *hostops.Trust, component, version string, client *http.Client, destDir string) (string, hostops.ReleaseManifest, hostops.ReleasePayload, error) {
	var signed hostops.ReleaseManifest
	var payload hostops.ReleasePayload
	if len(t.ReleaseKeys) == 0 {
		return "", signed, payload, errors.New("pin an independently verified release signing key first")
	}
	asset := component + "-" + runtime.GOOS + "-" + runtime.GOARCH
	base := releaseDownloadURL(version, asset)
	downloadMeta := func(rawURL string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.ContentLength > limit {
			return nil, fmt.Errorf("release asset %s unavailable (HTTP %d)", rawURL, res.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > limit {
			return nil, errors.New("release asset exceeds size limit")
		}
		return b, nil
	}
	manifestSuffix := ".release.json"
	if t.ReleaseAlgorithm() == signatures.MLDSA65 {
		manifestSuffix = ".release.pq.json"
	}
	metadata, err := downloadMeta(base+manifestSuffix, 16<<10)
	if err != nil {
		return "", signed, payload, err
	}
	if err := json.Unmarshal(metadata, &signed); err != nil {
		return "", signed, payload, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return "", signed, payload, err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", signed, payload, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > 256<<20 {
		return "", signed, payload, fmt.Errorf("release asset %s unavailable (HTTP %d)", base, res.StatusCode)
	}
	stagedPath := filepath.Join(destDir, component)
	digest, err := copyAndVerifyELF(res.Body, stagedPath, 256<<20)
	if err != nil {
		return "", signed, payload, err
	}
	payload, err = hostops.VerifyComponentReleaseDigestWithPublisher(t.ReleaseAlgorithm(), t.ReleaseKeys, signed, digest, component)
	if err != nil {
		_ = os.Remove(stagedPath)
		return "", signed, payload, fmt.Errorf("verify %s release: %w", component, err)
	}
	if payload.Version != version {
		_ = os.Remove(stagedPath)
		return "", signed, payload, fmt.Errorf("%s signed release version %s does not match %s", component, payload.Version, version)
	}
	return stagedPath, signed, payload, nil
}

// syncPanelUpgradeLocked runs while the caller holds acquireHostLock().
func syncPanelUpgradeLocked(m *hostops.Manifest, t *hostops.Trust, policy *hostops.Policy, out io.Writer) error {
	return syncPanelUpgradeWithOptionsLocked(m, t, policy, false, out)
}

func statusWarnWriter(out io.Writer) io.Writer {
	if out != nil {
		return out
	}
	return os.Stderr
}

func sendPanelUpgradeStatus(ctx context.Context, client *http.Client, endpoint string, body []byte, phase string, out io.Writer) {
	warn := statusWarnWriter(out)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to build upgrade status request (%s): %v\n", phase, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to report upgrade status (%s) to %s: %v\n", phase, endpoint, err)
		return
	}
	snippet, _ := io.ReadAll(io.LimitReader(res.Body, 512))
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		msg := strings.TrimSpace(string(snippet))
		if msg != "" {
			fmt.Fprintf(warn, "Warning: panel rejected upgrade status (%s) with HTTP %d: %s\n", phase, res.StatusCode, msg)
		} else {
			fmt.Fprintf(warn, "Warning: panel rejected upgrade status (%s) with HTTP %d\n", phase, res.StatusCode)
		}
	}
}

func reportPanelUpgradeStatus(m *hostops.Manifest, t *hostops.Trust, intent PanelUpgradeIntent, phase, message string, out io.Writer) {
	if intent.AgentID == "" || intent.Nonce == "" {
		return
	}
	warn := statusWarnWriter(out)
	report := PanelUpgradeStatusReport{
		AgentID:       intent.AgentID,
		Nonce:         intent.Nonce,
		TargetVersion: intent.TargetVersion,
		Phase:         phase,
		Message:       truncateStatusMessage(message),
		ReportedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	// Persist locally so operators inspecting disk can always see the latest phase.
	statusPath := filepath.Join(journalDir(m), panelUpgradeStatusFile)
	if err := ensureTrustedDir(filepath.Dir(statusPath)); err == nil {
		_ = hostops.WriteJSON(statusPath, report, 0o600)
	}
	store, err := credentials.Open(m.CredentialsFile)
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to open agent credentials for upgrade status report (%s): %v\n", phase, err)
		return
	}
	id, ok := store.Identity()
	if !ok || id.PrivateKey == "" {
		fmt.Fprintf(warn, "Warning: missing agent identity for upgrade status report (%s)\n", phase)
		return
	}
	priv, err := base64.StdEncoding.DecodeString(id.PrivateKey)
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to decode agent private key for upgrade status report (%s): %v\n", phase, err)
		return
	}
	signed, err := signPanelUpgradeStatus(report, id.Algorithm(), priv)
	clear(priv)
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to sign upgrade status report (%s): %v\n", phase, err)
		return
	}
	body, err := json.Marshal(signed)
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to marshal upgrade status report (%s): %v\n", phase, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	httpClient, err := t.PanelHTTPClient(&http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	})
	if err != nil {
		fmt.Fprintf(warn, "Warning: failed to build panel HTTP client for upgrade status report (%s): %v\n", phase, err)
		return
	}
	endpoint := strings.TrimRight(t.Endpoint, "/") + "/api/agent-upgrade/status"
	sendPanelUpgradeStatus(ctx, httpClient, endpoint, body, phase, warn)
}

func syncPanelUpgradeWithOptionsLocked(m *hostops.Manifest, t *hostops.Trust, policy *hostops.Policy, allowDowngrade bool, out io.Writer) error {
	_, err := syncPanelUpgradeWithContextLocked(context.Background(), m, t, policy, allowDowngrade, out)
	return err
}

func syncPanelUpgradeWithContextLocked(parentCtx context.Context, m *hostops.Manifest, t *hostops.Trust, policy *hostops.Policy, allowDowngrade bool, out io.Writer) (bool, error) {
	if err := noPendingHostTransaction(m); err != nil {
		return false, err
	}
	pending, pendingBackup, err := pendingSoftwareUpgrade(m)
	if err != nil {
		return false, err
	}
	if pending != nil {
		if err := pendingUpgradeMatchesPolicy(pending, policy.HelperInstalled); err != nil {
			return false, err
		}
		if _, err := verifyUpgradeBackups(m, pending, pendingBackup); err != nil {
			return false, fmt.Errorf("pending upgrade backups invalid; installed programs unchanged: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(parentCtx, 4*time.Minute)
	defer cancel()
	intent, err := fetchPanelUpgradeIntent(ctx, t)
	if err != nil {
		return false, err
	}
	if intent == nil {
		return false, nil
	}
	if err := verifyPanelUpgradeIntent(*intent, t.AgentID, t.PanelKeys, time.Now().UTC()); err != nil {
		return false, fmt.Errorf("rejected panel upgrade intent: %w", err)
	}
	if pending == nil {
		terminal := readTerminalUpgradeRecord(m)
		if skipTerminalUpgradeIfRecorded(*intent, terminal, allowDowngrade, out, func(phase, message string) {
			reportPanelUpgradeStatus(m, t, *intent, phase, message, out)
		}) {
			return false, nil
		}
	}
	recordFailure := func(phase string, err error) (bool, error) {
		writeTerminalUpgradeRecord(m, *intent, phase, err.Error())
		reportPanelUpgradeStatus(m, t, *intent, phase, err.Error(), out)
		return false, err
	}
	applied := readAppliedUpgradeRecord(m)
	alreadyApplied, err := checkPanelUpgradePolicy(*intent, ReleaseVersion, applied, allowDowngrade)
	if err != nil {
		return recordFailure("failed", err)
	}
	if pending != nil {
		alreadyApplied = false
	}
	if alreadyApplied {
		if applied == nil || applied.Nonce != intent.Nonce {
			recordPath := filepath.Join(journalDir(m), panelUpgradeAppliedFile)
			if err := ensureTrustedDir(filepath.Dir(recordPath)); err != nil {
				return false, err
			}
			if err := hostops.WriteJSON(recordPath, appliedUpgradeRecord{
				Version:  intent.TargetVersion,
				Nonce:    intent.Nonce,
				IssuedAt: intent.IssuedAt,
				At:       time.Now().UTC(),
			}, 0o600); err != nil {
				return false, err
			}
			clearTerminalUpgradeRecord(m)
			reportPanelUpgradeStatus(m, t, *intent, "completed", "Upgraded to "+intent.TargetVersion, out)
		}
		return false, nil
	}
	fmt.Fprintf(out, "Verified panel upgrade intent for %s; downloading signed release artifacts.\n", intent.TargetVersion)
	reportPanelUpgradeStatus(m, t, *intent, "downloading", "Downloading signed release binaries", out)
	if err := ensureTrustedDir(journalDir(m)); err != nil {
		return recordFailure("failed", err)
	}
	stageDir, err := os.MkdirTemp(journalDir(m), "stage-")
	if err != nil {
		return recordFailure("failed", err)
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return recordFailure("failed", err)
	}
	client := newReleaseClient()
	agentPath, _, _, err := downloadSignedComponentToFile(ctx, t, "komari-agent", intent.TargetVersion, client, stageDir)
	if err != nil {
		return recordFailure("failed", err)
	}
	hostPath, _, _, err := downloadSignedComponentToFile(ctx, t, "komari-host", intent.TargetVersion, client, stageDir)
	if err != nil {
		return recordFailure("failed", err)
	}
	var helperPath string
	if policy.HelperInstalled {
		helperPath, _, _, err = downloadSignedComponentToFile(ctx, t, "komari-agent-rescue", intent.TargetVersion, client, stageDir)
		if err != nil {
			return recordFailure("failed", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("panel upgrade cancelled before replacement: %w", err)
	}
	upgradeStartedAt := time.Now().UTC()
	reportPanelUpgradeStatus(m, t, *intent, "applying", "Applying atomic binary replacement", out)
	if err := applyPanelUpgradeLocked(m, t, policy, intent.TargetVersion, agentPath, hostPath, helperPath, pending, pendingBackup, out); err != nil {
		phase := "failed"
		if strings.Contains(err.Error(), "previous binaries restored") {
			phase = "rolled_back"
		}
		return recordFailure(phase, err)
	}
	// Ensure the timer exists/matches in-process while still holding the host
	// lock; the caller refreshes via the newly installed komari-host binary
	// only after releasing acquireHostLock().
	if err := ensurePanelTrustTimerCurrent(m); err != nil {
		fmt.Fprintf(out, "Warning: failed to ensure panel trust timer after upgrade: %v\n", err)
	}
	recordPath := filepath.Join(journalDir(m), panelUpgradeAppliedFile)
	if err := ensureTrustedDir(filepath.Dir(recordPath)); err != nil {
		return true, err
	}
	if err := hostops.WriteJSON(recordPath, appliedUpgradeRecord{
		Version:  intent.TargetVersion,
		Nonce:    intent.Nonce,
		IssuedAt: intent.IssuedAt,
		At:       time.Now().UTC(),
	}, 0o600); err != nil {
		return true, err
	}
	clearTerminalUpgradeRecord(m)
	reportPanelUpgradeStatus(m, t, *intent, "completed", "Upgraded to "+intent.TargetVersion, out)
	// Clean all completed/restored backup directories only after confirming the
	// upgraded service is healthy and reconnected to the panel.
	activeNow, activeErr := upgradeServiceActive(m.ServiceName, false)
	if activeErr == nil && !activeNow {
		_, _ = pruneAllCompletedUpgradeBackups(m, out)
	} else {
		verifyCtx, verifyCancel := context.WithTimeout(parentCtx, 30*time.Second)
		defer verifyCancel()
		if err := verifyAgentHealthyAndConnected(verifyCtx, m, upgradeStartedAt, 30*time.Second); err == nil {
			if _, pruneErr := pruneAllCompletedUpgradeBackups(m, out); pruneErr != nil {
				fmt.Fprintf(out, "Warning: failed to clean old upgrade backups: %v\n", pruneErr)
			}
		} else {
			fmt.Fprintf(out, "Retaining upgrade backups until agent reconnects to panel (%v); deferred cleanup will run on next renewal tick.\n", err)
		}
	}
	return true, nil
}

func applyPanelUpgradeLocked(m *hostops.Manifest, t *hostops.Trust, policy *hostops.Policy, version, agentPath, hostPath, helperPath string, pending *softwareUpgrade, pendingBackup string, out io.Writer) (result error) {
	if err := ensureExecutionAccount(); err != nil {
		return err
	}
	units := []string{m.ServiceName}
	paths := []string{m.Executable, m.HostTool}
	modes := []os.FileMode{0o755, 0o755}
	replacementPaths := []string{agentPath, hostPath}
	var cfgBytes []byte
	var backupPaths []string
	if pending != nil {
		var err error
		backupPaths, err = verifyUpgradeBackups(m, pending, pendingBackup)
		if err != nil {
			return fmt.Errorf("pending upgrade backups invalid; installed programs unchanged: %w", err)
		}
	}
	if policy.HelperInstalled {
		units = append(units, helperUnit(m))
		paths = upgradePaths(m)
		modes = []os.FileMode{0o755, 0o755, 0o755, 0o600}
		replacementPaths = []string{agentPath, hostPath, helperPath}
		configPath := helperConfig(m)
		if pending != nil {
			configPath = filepath.Join(pendingBackup, "3")
		}
		var cfg rescue.Config
		if err := hostops.ReadJSON(configPath, &cfg, true); err != nil {
			return err
		}
		if err := validateUpgradeConfig(m, t, cfg); err != nil {
			return err
		}
		if err := hostops.TrustedPath(helperUnitPath(m)); err != nil {
			return err
		}
		actual, err := observe(helperUnit(m))
		if err != nil {
			return err
		}
		argv, err := parseExecStart(actual.ExecStart)
		if err != nil || len(argv) != 3 || argv[0] != helperBinary(m) || argv[1] != "--config" || argv[2] != helperConfig(m) || actual.FragmentPath != helperUnitPath(m) || actual.User != "root" || actual.DropInPaths != "" {
			return errors.New("installed rescue unit differs from its protected installation; review locally before upgrade")
		}
		cfg.Version = version
		if t.AgentCAFile != "" {
			cfg.UsePostQuantumEndpoint(t.Endpoint)
		} else if t.AgentPinFile != "" || t.AgentPanelKey != "" {
			cfg.Endpoint, cfg.Action.ControlPlaneURL = t.Endpoint, t.Endpoint
			cfg.IgnoreUnsafeCert = false
		}
		cfgBytes, err = json.Marshal(cfg)
		if err != nil {
			return err
		}
	}
	active := make([]bool, len(units))
	backup := pendingBackup
	previousAttempt := ""
	backupCreated := false
	prepared := false
	defer func() {
		if backupCreated && !prepared {
			_ = os.RemoveAll(backup)
		}
	}()
	if pending != nil {
		active, modes = pending.Active, pending.Modes
		previousAttempt = fmt.Sprintf("attempt-%d.json", time.Now().UnixNano())
		previousBytes, err := os.ReadFile(filepath.Join(backup, "upgrade.json"))
		if err != nil {
			return err
		}
		if err := hostops.AtomicWrite(filepath.Join(backup, previousAttempt), previousBytes, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(out, "Recovering pending upgrade phase=%s version=%s using original protected backups; previous attempt=%s/%s\n", pending.Phase, pending.Version, backup, previousAttempt)
	} else {
		for i, unit := range units {
			var err error
			active[i], err = upgradeServiceActive(unit, i == 1)
			if err != nil {
				return err
			}
		}
		parent := journalDir(m)
		if err := ensureTrustedDir(parent); err != nil {
			return err
		}
		for i, path := range paths {
			if err := hostops.TrustedPath(path); err != nil {
				return err
			}
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<20 {
				return fmt.Errorf("invalid installed upgrade file: %s", path)
			}
			modes[i] = info.Mode().Perm()
		}
		var err error
		backup, err = os.MkdirTemp(parent, "upgrade-")
		if err != nil {
			return err
		}
		backupCreated = true
		if err := os.Chmod(backup, 0o700); err != nil {
			return err
		}
		backupPaths = make([]string, len(paths))
		for i, path := range paths {
			dst := filepath.Join(backup, strconv.Itoa(i))
			if err := hostops.AtomicCopyFile(dst, path, 0o600); err != nil {
				return err
			}
			backupPaths[i] = dst
		}
	}
	writePhase := func(phase string) error {
		return hostops.WriteJSON(filepath.Join(backup, "upgrade.json"), softwareUpgrade{
			Phase:           phase,
			Version:         version,
			Manifest:        m.ManifestPath,
			Paths:           paths,
			Modes:           modes,
			Active:          active,
			At:              time.Now().UTC(),
			PreviousAttempt: previousAttempt,
		}, 0o600)
	}
	if err := writePhase("prepared"); err != nil {
		return err
	}
	prepared = true
	defer func() {
		if result == nil {
			return
		}
		var failures []error
		for _, unit := range units {
			if _, err := systemctl("stop", unit); err != nil {
				failures = append(failures, err)
			}
		}
		for i, path := range paths {
			if err := hostops.AtomicCopyFile(path, backupPaths[i], modes[i]); err != nil {
				failures = append(failures, err)
			}
		}
		if len(failures) == 0 {
			for i, unit := range units {
				if active[i] {
					if err := restartReviewedService(unit); err != nil {
						failures = append(failures, err)
					} else {
						want := m.Executable
						if i == 1 {
							want = helperBinary(m)
						}
						if err := verifyUpgradeService(unit, want); err != nil {
							failures = append(failures, err)
						}
					}
				}
			}
		}
		if len(failures) != 0 {
			_ = writePhase("restore_failed")
			result = fmt.Errorf("panel upgrade failed: %v; rollback incomplete: %w; protected backups=%s", result, errors.Join(failures...), backup)
		} else {
			_ = writePhase("restored")
			result = fmt.Errorf("panel upgrade failed; previous binaries restored: %w; backups=%s", result, backup)
		}
	}()
	for _, unit := range units {
		if _, err := systemctl("stop", unit); err != nil {
			return err
		}
	}
	if err := writePhase("replacing"); err != nil {
		return err
	}
	for i, src := range replacementPaths {
		if err := hostops.AtomicCopyFile(paths[i], src, modes[i]); err != nil {
			return err
		}
	}
	if policy.HelperInstalled {
		if err := hostops.AtomicWrite(paths[3], cfgBytes, modes[3]); err != nil {
			return err
		}
	}
	for i, unit := range units {
		if !active[i] {
			continue
		}
		if err := restartReviewedService(unit); err != nil {
			return err
		}
		want := m.Executable
		if i == 1 {
			want = helperBinary(m)
		}
		if err := verifyUpgradeService(unit, want); err != nil {
			return err
		}
	}
	if err := writePhase("completed"); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "Upgraded installation to signed release %s; backups=%s\n", version, backup)
	return err
}
