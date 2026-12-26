//go:build linux

package hostcmd

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/rescue"
	"github.com/r11234567/komari-proto/signatures"
)

// upgradeInstalledRescue updates an existing installation, never authorizes or
// installs rescue. The installer stages one exact release before calling it.
// Hold the same lock as apply/restore for the entire replacement and rollback.
func upgradeInstalledRescue(args []string, out io.Writer) (result error) {
	fs := flag.NewFlagSet("upgrade-installed-rescue", flag.ContinueOnError)
	fs.SetOutput(out)
	manifest := fs.String("manifest", "", "installed service manifest")
	agent := fs.String("agent-artifact", "", "staged Agent ELF")
	agentHash := fs.String("agent-sha256", "", "Agent SHA256 from the selected release")
	host := fs.String("host-artifact", "", "staged Host ELF")
	hostHash := fs.String("host-sha256", "", "Host SHA256 from the selected release")
	agentRelease := fs.String("agent-release-manifest", "", "publisher-signed Agent metadata (required for post-quantum upgrade)")
	hostRelease := fs.String("host-release-manifest", "", "publisher-signed Host metadata (required for post-quantum upgrade)")
	pqPublisher := fs.String("pq-publisher-file", "", "root-owned ML-DSA-65 publisher pin for upgrading a classic installation")
	helper := fs.String("helper-artifact", "", "staged rescue ELF")
	signature := fs.String("release-manifest", "", "publisher-signed rescue metadata")
	version := fs.String("version", "", "exact target release tag")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected upgrade arguments")
	}
	if err := validateReleaseTag(*version); err != nil {
		return err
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
	if err = noPendingHostTransaction(m); err != nil {
		return err
	}
	p, err := hostops.ReadPolicy(m)
	if err != nil {
		return err
	}
	if !p.HelperInstalled {
		return errors.New("rescue is not registered as installed; upgrades cannot grant installation consent")
	}
	pending, pendingBackup, err := pendingSoftwareUpgrade(m)
	if err != nil {
		return err
	}
	t, err := hostops.ReadTrust(m)
	if err != nil {
		return err
	}
	if err := ensureTrustedDir(journalDir(m)); err != nil {
		return err
	}
	stageDir, err := os.MkdirTemp(journalDir(m), "stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return err
	}
	if len(*agentHash) != 64 {
		return errors.New("Agent preflight: a trusted SHA-256 digest is required")
	}
	agentPath := filepath.Join(stageDir, "agent")
	agentDigest, err := stageVerifiedELFFile(*agent, agentPath, 256<<20)
	if err != nil {
		return fmt.Errorf("Agent preflight: %w", err)
	}
	if !strings.EqualFold(*agentHash, agentDigest) {
		return errors.New("Agent preflight: artifact checksum mismatch")
	}
	if len(*hostHash) != 64 {
		return errors.New("Host preflight: a trusted SHA-256 digest is required")
	}
	hostPath := filepath.Join(stageDir, "host")
	hostDigest, err := stageVerifiedELFFile(*host, hostPath, 256<<20)
	if err != nil {
		return fmt.Errorf("Host preflight: %w", err)
	}
	if !strings.EqualFold(*hostHash, hostDigest) {
		return errors.New("Host preflight: artifact checksum mismatch")
	}
	releaseAlgorithm, releaseKeys := t.ReleaseAlgorithm(), t.ReleaseKeys
	if releaseAlgorithm == signatures.Ed25519 && *pqPublisher != "" {
		publisher, err := readUpgradePublisher(*pqPublisher)
		if err != nil {
			return err
		}
		releaseAlgorithm, releaseKeys = signatures.MLDSA65, []credentials.PinnedKey{publisher}
	}
	if releaseAlgorithm == signatures.MLDSA65 {
		for _, staged := range []struct {
			component, manifest, digest string
		}{{"komari-agent", *agentRelease, agentDigest}, {"komari-host", *hostRelease, hostDigest}} {
			var signed hostops.ReleaseManifest
			if err := hostops.ReadJSON(staged.manifest, &signed, true); err != nil {
				return fmt.Errorf("read %s signed release metadata: %w", staged.component, err)
			}
			payload, err := hostops.VerifyComponentReleaseDigestWithPublisher(releaseAlgorithm, releaseKeys, signed, staged.digest, staged.component)
			if err != nil {
				return fmt.Errorf("verify %s signed release metadata: %w", staged.component, err)
			}
			if payload.Version != *version {
				return fmt.Errorf("%s signed release has version %s, expected %s", staged.component, payload.Version, *version)
			}
		}
	}
	var signedHelper hostops.ReleaseManifest
	if err := hostops.ReadJSON(*signature, &signedHelper, true); err != nil {
		return fmt.Errorf("rescue preflight; installed programs unchanged: %w", err)
	}
	helperPath := filepath.Join(stageDir, "helper")
	helperDigest, err := stageVerifiedELFFile(*helper, helperPath, 256<<20)
	if err != nil {
		return fmt.Errorf("rescue preflight; installed programs unchanged: %w", err)
	}
	payload, err := hostops.VerifyComponentReleaseDigestWithPublisher(releaseAlgorithm, releaseKeys, signedHelper, helperDigest, "komari-agent-rescue")
	if err != nil {
		return fmt.Errorf("rescue preflight; installed programs unchanged: %w", err)
	}
	if payload.Version != *version {
		return errors.New("signed rescue version differs from the selected Agent/Host release")
	}
	if ReleaseVersion != "" && ReleaseVersion != *version {
		return errors.New("target Host release differs from the selected upgrade version")
	}
	if err := ensureExecutionAccount(); err != nil {
		return err
	}
	var backupPaths []string
	var cfg rescue.Config
	configPath := helperConfig(m)
	if pending != nil {
		if err := pendingUpgradeMatchesPolicy(pending, true); err != nil {
			return err
		}
		backupPaths, err = verifyUpgradeBackups(m, pending, pendingBackup)
		if err != nil {
			return fmt.Errorf("pending upgrade backups invalid; installed programs unchanged: %w", err)
		}
		configPath = filepath.Join(pendingBackup, "3")
	}
	if err = hostops.ReadJSON(configPath, &cfg, true); err != nil {
		return err
	}
	if err = validateUpgradeConfig(m, t, cfg); err != nil {
		return err
	}
	if err = hostops.TrustedPath(helperUnitPath(m)); err != nil {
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
	units := []string{m.ServiceName, helperUnit(m)}
	active := make([]bool, len(units))
	paths := upgradePaths(m)
	modes := []os.FileMode{0o755, 0o755, 0o755, 0o600}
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
		// Preserve the exact failed attempt before starting a verified new one.
		// Reuse its original backups, never a mixture of partially installed files.
		previousAttempt = fmt.Sprintf("attempt-%d.json", time.Now().UnixNano())
		previousBytes, readErr := os.ReadFile(filepath.Join(backup, "upgrade.json"))
		if readErr != nil {
			return readErr
		}
		if err = hostops.AtomicWrite(filepath.Join(backup, previousAttempt), previousBytes, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(out, "Recovering pending upgrade phase=%s version=%s using original protected backups; previous attempt=%s/%s\n", pending.Phase, pending.Version, backup, previousAttempt)
	} else {
		for i, unit := range units {
			active[i], err = upgradeServiceActive(unit, i == 1)
			if err != nil {
				return err
			}
		}
		parent := journalDir(m)
		if err = ensureTrustedDir(parent); err != nil {
			return err
		}
		// Validate all originals before creating any journal/backup directory.
		for i, path := range paths {
			if err = hostops.TrustedPath(path); err != nil {
				return err
			}
			info, statErr := os.Stat(path)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > 256<<20 {
				return fmt.Errorf("invalid installed upgrade file: %s", path)
			}
			modes[i] = info.Mode().Perm()
		}
		backup, err = os.MkdirTemp(parent, "upgrade-")
		if err != nil {
			return err
		}
		backupCreated = true
		if err = os.Chmod(backup, 0o700); err != nil {
			return err
		}
		backupPaths = make([]string, len(paths))
		for i, path := range paths {
			dst := filepath.Join(backup, strconv.Itoa(i))
			if err = hostops.AtomicCopyFile(dst, path, 0o600); err != nil {
				return err
			}
			backupPaths[i] = dst
		}
	}
	if err = validateUpgradeJournal(m, &softwareUpgrade{Phase: "prepared", Manifest: m.ManifestPath, Paths: paths, Modes: modes, Active: active}); err != nil {
		return err
	}
	writePhase := func(phase string) error {
		return hostops.WriteJSON(filepath.Join(backup, "upgrade.json"), softwareUpgrade{Phase: phase, Version: *version, Manifest: m.ManifestPath, Paths: paths, Modes: modes, Active: active, At: time.Now().UTC(), PreviousAttempt: previousAttempt}, 0o600)
	}
	if err = writePhase("prepared"); err != nil {
		return err
	}
	prepared = true
	fmt.Fprintf(out, "Verified signed rescue release %s. Upgrading Agent, Host and installed rescue together; backups=%s\n", *version, backup)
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
			result = fmt.Errorf("upgrade failed: %v; rollback incomplete: %w; protected backups=%s", result, errors.Join(failures...), backup)
		} else {
			_ = writePhase("restored")
			result = fmt.Errorf("upgrade failed; previous Agent, Host, rescue and configuration restored: %w; backups=%s", result, backup)
		}
	}()
	for _, unit := range units {
		if _, err = systemctl("stop", unit); err != nil {
			return err
		}
	}
	if err = writePhase("replacing"); err != nil {
		return err
	}
	upgradeStartedAt := time.Now().UTC()
	for i, src := range []string{agentPath, hostPath, helperPath} {
		if err = hostops.AtomicCopyFile(paths[i], src, modes[i]); err != nil {
			return err
		}
	}
	cfg.Version = *version
	if t.AgentCAFile != "" {
		cfg.UsePostQuantumEndpoint(t.Endpoint)
	} else if t.AgentPinFile != "" || t.AgentPanelKey != "" {
		cfg.Endpoint, cfg.Action.ControlPlaneURL = t.Endpoint, t.Endpoint
		cfg.IgnoreUnsafeCert = false
	}
	if err = hostops.WriteJSON(helperConfig(m), cfg, modes[3]); err != nil {
		return err
	}
	for i, unit := range units {
		if !active[i] {
			continue
		}
		if err = restartReviewedService(unit); err != nil {
			return err
		}
		want := m.Executable
		if i == 1 {
			want = helperBinary(m)
		}
		if err = verifyUpgradeService(unit, want); err != nil {
			return err
		}
	}
	if err = writePhase("completed"); err != nil {
		return err
	}
	if err := ensurePanelTrustTimerCurrent(m); err != nil {
		fmt.Fprintf(out, "Warning: failed to ensure panel trust timer after upgrade: %v\n", err)
	}
	if !active[0] {
		_, _ = pruneAllCompletedUpgradeBackups(m, out)
	} else {
		verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer verifyCancel()
		if err := verifyAgentHealthyAndConnected(verifyCtx, m, upgradeStartedAt, 30*time.Second); err == nil {
			if _, pruneErr := pruneAllCompletedUpgradeBackups(m, out); pruneErr != nil {
				fmt.Fprintf(out, "Warning: failed to clean old upgrade backups: %v\n", pruneErr)
			}
		} else {
			fmt.Fprintf(out, "Retaining upgrade backups until agent reconnects to panel (%v); deferred cleanup will run on next renewal tick.\n", err)
		}
	}
	releaseLock()
	if err := refreshTimerViaInstalledHostFn(m, out); err != nil {
		fmt.Fprintf(out, "Warning: failed to refresh panel trust timer with upgraded host tool: %v\n", err)
	}
	_, err = fmt.Fprintf(out, "Agent, Host and installed rescue upgraded to %s; identities, authorization, credentials and previous active/stopped states retained.\n", *version)
	return err
}

func readUpgradePublisher(path string) (credentials.PinnedKey, error) {
	var metadata struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
		PublicKey string `json:"public_key"`
	}
	if err := hostops.ReadJSON(path, &metadata, true); err != nil {
		return credentials.PinnedKey{}, fmt.Errorf("read the root-owned migration publisher pin: %w", err)
	}
	public, err := base64.StdEncoding.DecodeString(metadata.PublicKey)
	if err != nil || metadata.KeyID == "" || metadata.Algorithm != "ML-DSA-65" || signatures.PublicAlgorithm(public) != signatures.MLDSA65 {
		return credentials.PinnedKey{}, errors.New("migration publisher pin must identify an ML-DSA-65 public key")
	}
	return credentials.PinnedKey{KeyID: metadata.KeyID, Algorithm: int32(signatures.MLDSA65), Value: metadata.PublicKey}, nil
}

func verifyUpgradeService(unit, executable string) error {
	o, err := observe(unit)
	if err != nil {
		return err
	}
	pid := o.MainPID
	for observation := 0; observation < 5; observation++ {
		time.Sleep(time.Second)
		o, err = observe(unit)
		exe, exeErr := os.Readlink("/proc/" + o.MainPID + "/exe")
		if err != nil || exeErr != nil || pid == "0" || pid == "" || o.MainPID != pid || exe != executable {
			return fmt.Errorf("service %s failed upgrade process/executable health checks", unit)
		}
	}
	return nil
}
