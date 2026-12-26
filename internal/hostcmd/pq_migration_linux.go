//go:build linux

package hostcmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/enrollment"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/privileged"
	"github.com/komari-monitor/komari-agent/core/statelock"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
)

type pqMigration struct {
	Trust         hostops.Trust             `json:"trust"`
	Identity      credentials.Identity      `json:"identity"`
	Pending       *enrollment.PendingReauth `json:"pending,omitempty"`
	RestartAgent  bool                      `json:"restart_agent"`
	RestartRescue bool                      `json:"restart_rescue"`
	ResetApproval bool                      `json:"reset_approval"`
}

func migratePQ(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("migrate-pq", flag.ContinueOnError)
	fs.SetOutput(out)
	manifest := fs.String("manifest", "", "installed service manifest")
	endpoint := fs.String("endpoint", "", "panel HTTPS origin (defaults to the installed panel)")
	fingerprint := fs.String("panel-fingerprint", "", "SHA-256 fingerprint from the authenticated panel bind page")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected migration arguments")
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
	if err := noPendingPrivilegeTransaction(m); err != nil {
		return err
	}
	if err := rejectPendingSoftwareUpgrade(m); err != nil {
		return err
	}
	if _, err := stateDirectories(m); err != nil {
		return err
	}
	old, err := hostops.ReadTrust(m)
	if err != nil {
		return err
	}
	policy, err := hostops.ReadPolicy(m)
	if err != nil {
		return err
	}
	account, err := pqMigrationAccount(m, old, policy)
	if err != nil {
		return err
	}
	if err := ensureTrustedDir(journalDir(m)); err != nil {
		return err
	}
	if err := os.Chmod(journalDir(m), 0o700); err != nil {
		return err
	}
	journal := filepath.Join(journalDir(m), "pq-migration.json")
	var migration pqMigration
	err = hostops.ReadJSON(journal, &migration, true)
	if errors.Is(err, os.ErrNotExist) {
		migration, err = preparePQMigration(m, old, policy, account, *endpoint, *fingerprint, out)
		if err != nil {
			return err
		}
		if migration.Identity.AgentID == "" && migration.Pending == nil {
			return nil
		}
		if err := hostops.WriteJSON(journal, migration, 0o600); err != nil {
			return fmt.Errorf("record migration: %w", err)
		}
	} else if err != nil {
		return err
	}
	if migration.Pending != nil {
		if err := finishPQMigrationEnrollment(m, old, journal, &migration, out); err != nil {
			return err
		}
	}
	if err := completePQMigration(m, old, policy, account, journal, migration); err != nil {
		return fmt.Errorf("migration is recorded; rerun the same migration command to resume: %w", err)
	}
	_, err = fmt.Fprintf(out, "Agent %s and protected Host trust now use ML-DSA-65 at %s. Restored previous service state. Review privileged settings in the panel.\n", migration.Trust.AgentID, migration.Trust.Endpoint)
	return err
}

func pqMigrationAccount(m *hostops.Manifest, trust *hostops.Trust, policy *hostops.Policy) (*syscall.Credential, error) {
	observed, err := observe(m.ServiceName)
	if err != nil {
		return nil, err
	}
	argv, err := parseExecStart(observed.ExecStart)
	if err != nil || argv[0] != m.Executable {
		return nil, errors.New("systemd executable differs from the protected manifest")
	}
	if policy.PrivilegeMode == 1 {
		if observed.User != "" && observed.User != "root" {
			return nil, errors.New("systemd service account differs from protected root policy")
		}
		return &syscall.Credential{}, nil
	}
	if policy.PrivilegeMode != 2 || observed.User != trust.ServiceUser {
		return nil, errors.New("systemd service account differs from protected Host trust")
	}
	u, err := user.Lookup(trust.ServiceUser)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil || uid == 0 {
		return nil, errors.New("invalid non-root service UID")
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, errors.New("invalid service GID")
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

func preparePQMigration(m *hostops.Manifest, old *hostops.Trust, policy *hostops.Policy, account *syscall.Credential, endpoint, fingerprint string, out io.Writer) (pqMigration, error) {
	var migration pqMigration
	candidate, err := hostops.ReadCandidate(m.CredentialsFile)
	if err != nil {
		return migration, err
	}
	var current credentials.Identity
	if err := json.Unmarshal(candidate, &current); err != nil || current.AgentID != old.AgentID {
		return migration, errors.New("credentials do not match the existing protected Host Agent ID")
	}
	if endpoint == "" {
		endpoint = old.Endpoint
	}
	if _, err := agenttransport.CanonicalOrigin(endpoint); err != nil {
		return migration, fmt.Errorf("%w; supply the panel's public address using --endpoint https://your-panel", err)
	}
	endpoint = strings.TrimSuffix(endpoint, "/")
	if fingerprint == "" && old.Endpoint == endpoint && old.AgentPanelKey != "" && current.AgentPanelKey == old.AgentPanelKey {
		public, err := base64.StdEncoding.Strict().DecodeString(old.AgentPanelKey)
		if err != nil {
			return migration, err
		}
		digest := sha256.Sum256(public)
		fingerprint = hex.EncodeToString(digest[:])
	}
	if fingerprint == "" {
		fmt.Fprintf(out, "Copy the SHA-256 fingerprint from the authenticated %s/bind page.\nSHA-256: ", endpoint)
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, 128)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return migration, err
		}
		fingerprint = strings.TrimSpace(line)
		if fingerprint == "" {
			return migration, errors.New("provide the verified panel SHA-256 fingerprint using --panel-fingerprint")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	next := *old
	access, err := hostops.ReadAccess(old)
	if err != nil {
		return migration, err
	}
	if old.AccessConfigFile == "" {
		observation, err := observe(m.ServiceName)
		if err != nil {
			return migration, err
		}
		argv, err := parseExecStart(observation.ExecStart)
		if err != nil {
			return migration, err
		}
		bootstrap, err := readLegacyBootstrap(argv, func(path string) ([]byte, error) {
			if err := hostops.TrustedPath(path); err != nil {
				return nil, err
			}
			return hostops.ReadCandidate(path)
		})
		if err != nil {
			return migration, err
		}
		access.ClientID, access.ClientSecret = bootstrap.CFAccessClientID, bootstrap.CFAccessClientSecret
		if (access.ClientID == "") != (access.ClientSecret == "") {
			return migration, errors.New("existing Cloudflare Access credentials must be configured as a pair")
		}
		if access.ClientID != "" {
			next.AccessConfigFile = filepath.Join(journalDir(m), "pq-access.json")
		}
	}
	if access.ClientID != "" && endpoint != old.Endpoint {
		return migration, errors.New("existing Cloudflare Access credentials are bound to the installed endpoint; review them locally before changing the panel address")
	}
	headers := make(http.Header)
	if access.ClientID != "" {
		headers.Set("Cf-Access-Client-Id", access.ClientID)
		headers.Set("Cf-Access-Client-Secret", access.ClientSecret)
	}
	base := &http.Client{Timeout: 30 * time.Second}
	public, err := agenttransport.FetchPanelKey(ctx, base, endpoint, fingerprint, headers)
	if err != nil {
		return migration, err
	}
	if next.AccessConfigFile != old.AccessConfigFile {
		if err := hostops.WriteJSON(next.AccessConfigFile, access, 0o600); err != nil {
			return migration, err
		}
	}
	next.Endpoint, next.AgentCAFile, next.AgentPinFile = endpoint, "", ""
	next.AgentPanelKey = base64.StdEncoding.EncodeToString(public)
	digest := sha256.Sum256(public)
	keyID := base64.RawURLEncoding.EncodeToString(digest[:16])
	next.PanelKeys = []credentials.PinnedKey{{Algorithm: int32(signatures.MLDSA65), KeyID: keyID, Value: next.AgentPanelKey}}
	next.TrustRevision, next.TrustSigningKeyID, next.RestartAfterRotation = 0, "", false
	if err := next.Validate(); err != nil {
		return migration, err
	}
	if err := runPQEnrollmentWriter(m, account, nil); err != nil {
		return migration, fmt.Errorf("service account cannot write its enrollment files: %w", err)
	}
	agentActive, err := upgradeServiceActive(m.ServiceName+".service", false)
	if err != nil {
		return migration, err
	}
	rescueActive := false
	if policy.HelperInstalled {
		rescueActive, err = upgradeServiceActive(helperUnit(m), true)
		if err != nil {
			return migration, err
		}
	}
	migration = pqMigration{Trust: next, RestartAgent: agentActive, RestartRescue: rescueActive}
	if current.Algorithm() == signatures.MLDSA65 && current.Endpoint == endpoint && current.AgentPanelKey == next.AgentPanelKey {
		if old.Endpoint == endpoint && old.AgentPanelKey == next.AgentPanelKey {
			fmt.Fprintln(out, "Agent and protected Host trust already use the verified post-quantum identity.")
			return pqMigration{}, nil
		}
		migration.Identity = current
		return migration, nil
	}
	if current.Algorithm() != old.Identity().Algorithm() || current.Endpoint != old.Endpoint {
		return pqMigration{}, errors.New("existing credentials differ from Host trust and from the verified migration target")
	}
	transport, err := next.PanelHTTPClient(base)
	if err != nil {
		return pqMigration{}, err
	}
	client, err := enrollment.NewForPinnedHost(endpoint, next.AgentPanelKey, transport)
	if err != nil {
		return pqMigration{}, err
	}
	pending, err := client.BeginPinnedReauth(ctx, current)
	migration.Pending = &pending
	migration.ResetApproval = true
	return migration, err
}

func finishPQMigrationEnrollment(m *hostops.Manifest, old *hostops.Trust, journal string, migration *pqMigration, out io.Writer) error {
	next, pending := migration.Trust, *migration.Pending
	if err := next.Validate(); err != nil {
		return err
	}
	if next.ServiceID != m.ServiceName || next.AgentID != old.AgentID || next.ServiceUser != old.ServiceUser || pending.Identity.AgentID != old.AgentID {
		return errors.New("staged enrollment belongs to a different Host installation")
	}
	transport, err := next.PanelHTTPClient(&http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	client, err := enrollment.NewForPinnedHost(next.Endpoint, next.AgentPanelKey, transport)
	if err != nil {
		return err
	}
	target := pending.Instruction.VerificationURIComplete
	if target == "" {
		target = pending.Instruction.VerificationURI
	}
	fmt.Fprintf(out, "Open %s and approve the existing node %s. Verification code: %s\n", target, old.AgentID, pending.Instruction.UserCode)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	id, err := client.FinishPinnedReauth(ctx, pending)
	if errors.Is(err, enrollment.ErrEnrollmentExpired) || errors.Is(err, enrollment.ErrEnrollmentDenied) {
		removeErr := os.Remove(journal)
		if removeErr == nil {
			removeErr = statelock.SyncDirectory(filepath.Dir(journal))
		}
		return errors.Join(fmt.Errorf("%w; rerun the same migration command to request approval again", err), removeErr)
	}
	if err != nil {
		return fmt.Errorf("enrollment is recorded; rerun the same migration command to resume: %w", err)
	}
	migration.Identity, migration.Pending = id, nil
	return hostops.WriteJSON(journal, migration, 0o600)
}

type pqMigrationOps struct {
	stopService     func(unit string) error
	writeEnrollment func(m *hostops.Manifest, account *syscall.Credential, w *pqEnrollmentWrite) error
	writeTrust      func(path string, trust *hostops.Trust) error
	restartService  func(unit string) error
	removeJournal   func(path string) error
	syncJournalDir  func(dir string) error
}

func defaultPQMigrationOps() pqMigrationOps {
	return pqMigrationOps{
		stopService: func(unit string) error {
			_, err := systemctl("stop", unit)
			return err
		},
		writeEnrollment: runPQEnrollmentWriter,
		writeTrust: func(path string, trust *hostops.Trust) error {
			return hostops.WriteJSON(path, trust, 0o644)
		},
		restartService: restartReviewedService,
		removeJournal:  os.Remove,
		syncJournalDir: statelock.SyncDirectory,
	}
}

func completePQMigration(m *hostops.Manifest, old *hostops.Trust, policy *hostops.Policy, account *syscall.Credential, journal string, migration pqMigration) error {
	return completePQMigrationWithOps(m, old, policy, account, journal, migration, defaultPQMigrationOps())
}

func completePQMigrationWithOps(m *hostops.Manifest, old *hostops.Trust, policy *hostops.Policy, account *syscall.Credential, journal string, migration pqMigration, ops pqMigrationOps) error {
	next, id := migration.Trust, migration.Identity
	if err := next.Validate(); err != nil {
		return err
	}
	if next.ServiceID != m.ServiceName || next.AgentID != old.AgentID || next.ServiceUser != old.ServiceUser ||
		next.AgentPanelKey == "" || next.AgentPanelKey != id.AgentPanelKey || id.AgentID != next.AgentID ||
		id.Endpoint != next.Endpoint || id.Algorithm() != signatures.MLDSA65 || id.RefreshToken == "" || id.AccessToken == "" {
		return errors.New("staged post-quantum credentials do not match the protected migration")
	}
	if _, _, err := id.Signer(); err != nil {
		return err
	}
	if migration.RestartRescue && !policy.HelperInstalled {
		return errors.New("protected Rescue installation changed during migration")
	}
	agentUnit := m.ServiceName + ".service"
	rescueUnit := helperUnit(m)
	agentStopped := false
	rescueStopped := false
	attemptedAgentRestart := false
	attemptedRescueRestart := false
	recoverServices := func(cause error) error {
		var errs []error
		errs = append(errs, cause)
		if agentStopped && !attemptedAgentRestart && migration.RestartAgent {
			attemptedAgentRestart = true
			if rerr := ops.restartService(agentUnit); rerr != nil {
				errs = append(errs, fmt.Errorf("recover %s: %w", agentUnit, rerr))
			}
		}
		if rescueStopped && !attemptedRescueRestart && migration.RestartRescue {
			attemptedRescueRestart = true
			if rerr := ops.restartService(rescueUnit); rerr != nil {
				errs = append(errs, fmt.Errorf("recover %s: %w", rescueUnit, rerr))
			}
		}
		return errors.Join(errs...)
	}
	if policy.HelperInstalled {
		if err := ops.stopService(rescueUnit); err != nil {
			return err
		}
		rescueStopped = true
	}
	if err := ops.stopService(agentUnit); err != nil {
		return recoverServices(err)
	}
	agentStopped = true
	write := pqEnrollmentWrite{Identity: id, ResetApproval: migration.ResetApproval}
	if err := ops.writeEnrollment(m, account, &write); err != nil {
		return recoverServices(err)
	}
	if err := ops.writeTrust(hostops.TrustPath(m), &next); err != nil {
		return recoverServices(err)
	}
	if migration.RestartAgent {
		attemptedAgentRestart = true
		if err := ops.restartService(agentUnit); err != nil {
			return recoverServices(err)
		}
	}
	if migration.RestartRescue {
		attemptedRescueRestart = true
		if err := ops.restartService(rescueUnit); err != nil {
			return recoverServices(err)
		}
	}
	if err := ops.removeJournal(journal); err != nil {
		return err
	}
	return ops.syncJournalDir(filepath.Dir(journal))
}

type pqEnrollmentWrite struct {
	Identity      credentials.Identity
	ResetApproval bool
}

func runPQEnrollmentWriter(m *hostops.Manifest, account *syscall.Credential, enrollmentWrite *pqEnrollmentWrite) error {
	child := exec.Command(m.HostTool, "write-pq-enrollment", m.ManifestPath)
	child.Env = []string{"PATH=/usr/bin:/bin"}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: account}
	if enrollmentWrite != nil {
		data, err := json.Marshal(enrollmentWrite)
		if err != nil {
			return err
		}
		child.Stdin = bytes.NewReader(data)
	}
	var output limitedBuffer
	child.Stderr = &output
	if err := child.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(output.String()))
	}
	return nil
}

// The state writer runs as the existing systemd account. In particular, root
// never opens a temporary output in a directory writable by a non-root daemon.
func writePQEnrollment(args []string) error {
	if len(args) != 1 {
		return errors.New("installed manifest required")
	}
	m, err := resolveManifest(args[0])
	if err != nil {
		return err
	}
	policy, err := hostops.ReadPolicy(m)
	if err != nil {
		return err
	}
	if (policy.PrivilegeMode == 1) != (os.Geteuid() == 0) {
		return errors.New("post-quantum enrollment must be written as the systemd service account")
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		if _, err := credentials.Open(m.CredentialsFile); err != nil {
			return err
		}
		for _, path := range []string{m.CredentialsFile, m.PrivilegedStateFile} {
			f, err := os.CreateTemp(filepath.Dir(path), ".pq-write-check-*")
			if err != nil {
				return err
			}
			closeErr := f.Close()
			if err := errors.Join(closeErr, os.Remove(f.Name())); err != nil {
				return err
			}
		}
		_, err := privileged.Open(m.PrivilegedStateFile)
		return err
	}
	var write pqEnrollmentWrite
	if err := json.Unmarshal(data, &write); err != nil {
		return err
	}
	release, err := statelock.Acquire(m.PrivilegedStateFile + ".daemon.lock")
	if err != nil {
		return err
	}
	defer release()
	store, err := credentials.Open(m.CredentialsFile)
	if err != nil {
		return err
	}
	current, ok := store.Identity()
	if !ok || current.AgentID != write.Identity.AgentID {
		return errors.New("post-quantum credentials must retain the installed Agent ID")
	}
	if current.KeyID == write.Identity.KeyID && current.Endpoint == write.Identity.Endpoint && current.AgentPanelKey == write.Identity.AgentPanelKey && current.EnrolledAt.Equal(write.Identity.EnrolledAt) {
		// A restart after both writes may already have renewed the new credentials.
		return nil
	}
	if !write.ResetApproval {
		return errors.New("previously enrolled post-quantum credentials changed while recovering Host trust")
	}
	state, err := privileged.Open(m.PrivilegedStateFile)
	if err != nil {
		return err
	}
	if err := state.ResetForReenrollment(); err != nil {
		return err
	}
	return store.Save(write.Identity)
}
