package pluginprobe

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var bwrapCandidates = []string{"/usr/bin/bwrap", "/bin/bwrap"}

func trustedBwrapPath() (string, error) {
	var missingErr error
	for _, candidate := range bwrapCandidates {
		err := hostops.TrustedPath(candidate)
		if err == nil {
			return candidate, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", &sandboxDiagnosticError{
				diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH,
				cause:      fmt.Errorf("trusted bubblewrap executable check failed: %w", err),
			}
		}
		missingErr = err
	}
	if missingErr == nil {
		missingErr = os.ErrNotExist
	}
	return "", &sandboxDiagnosticError{
		diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_BWRAP_MISSING,
		cause:      errors.New("trusted bubblewrap executable is missing"),
	}
}

type LocalPolicy struct {
	AgentID            string  `json:"agent_id"`
	Service            string  `json:"service_id"`
	AllowSandboxEgress bool    `json:"allow_sandbox_egress,omitempty"`
	DenySandboxEgress  bool    `json:"deny_sandbox_egress,omitempty"`
	Grants             []Grant `json:"grants"`
}

type CapabilityFlags struct {
	SandboxEgressApproved bool
	SandboxEgressDenied   bool
	SupportsSandboxExec   bool
	SupportsHostExec      bool
}

type CapabilitySnapshot struct {
	Availability          pluginjobv1.Availability
	SandboxDiagnostic     pluginjobv1.SandboxDiagnostic
	SandboxDetail         string
	Trust                 *hostops.Trust
	Grants                []Grant
	Supported             []pluginjob.TaskKey
	TaskDiagnostics       []*pluginjobv1.TaskReadiness
	Flags                 CapabilityFlags
	SupportsPreparePlugin bool
}

func PolicyPath(m *hostops.Manifest) string {
	return filepath.Join(filepath.Dir(m.HostPolicyFile), m.ServiceName+".plugin-jobs.json")
}

func CapabilityPaths(m *hostops.Manifest) []string {
	return []string{m.ManifestPath, m.HostPolicyFile, hostops.TrustPath(m), m.HostTool,
		"/usr/bin/bwrap", "/bin/bwrap", "/etc/apparmor.d/komari-bwrap",
		PolicyPath(m), mediaUnlockPolicyPath(m), filepath.Join(filepath.Dir(m.HostTool), mediaUnlockExecutable),
		ipqaArchiveDir(m)}
}

type sandboxDiagnosticError struct {
	diagnostic pluginjobv1.SandboxDiagnostic
	cause      error
}

func (e *sandboxDiagnosticError) Error() string { return e.cause.Error() }
func (e *sandboxDiagnosticError) Unwrap() error { return e.cause }

type taskDiagnosticError struct {
	diagnostic pluginjobv1.TaskDiagnostic
	cause      error
}

func (e *taskDiagnosticError) Error() string { return e.cause.Error() }
func (e *taskDiagnosticError) Unwrap() error { return e.cause }

func classifyHostSetupError(err error) pluginjobv1.SandboxDiagnostic {
	if err == nil {
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED
	}
	var diagErr *sandboxDiagnosticError
	if errors.As(err, &diagErr) && (diagErr.diagnostic == pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_NON_SYSTEMD ||
		diagErr.diagnostic == pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH) {
		return diagErr.diagnostic
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "group-writable") || strings.Contains(msg, "world-writable") ||
		strings.Contains(msg, "symlink") || strings.Contains(msg, "not owned by root") {
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH
	}
	return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED
}

func classifySandboxError(err error) pluginjobv1.SandboxDiagnostic {
	if err == nil {
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED
	}
	var diagErr *sandboxDiagnosticError
	if errors.As(err, &diagErr) && diagErr.diagnostic != pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED {
		return diagErr.diagnostic
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "user namespace"), strings.Contains(msg, "setting up uid map"),
		strings.Contains(msg, "permission denied"), strings.Contains(msg, "operation not permitted"):
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_USERNS_RESTRICTED
	case strings.Contains(msg, "group-writable"), strings.Contains(msg, "world-writable"),
		strings.Contains(msg, "symlink"), strings.Contains(msg, "not owned by root"):
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH
	default:
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_CHECK_FAILED
	}
}

func classifyTaskError(err error) pluginjobv1.TaskDiagnostic {
	if err == nil {
		return pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_UNSPECIFIED
	}
	var diagErr *taskDiagnosticError
	if errors.As(err, &diagErr) && diagErr.diagnostic != pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_UNSPECIFIED {
		return diagErr.diagnostic
	}
	return pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_CHECK_FAILED
}

// HostTrust uses the same protected installation and pins as Rescue Helper.
func HostTrust(m *hostops.Manifest) (*hostops.Trust, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errors.New("legacy plugin tasks require root")
	}
	if m == nil || m.InitSystem != "systemd" || !hostops.ValidService(m.ServiceName) {
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_NON_SYSTEMD,
			cause:      errors.New("legacy plugin tasks require a managed Linux systemd Agent"),
		}
	}
	if err := hostops.TrustedPath(m.ManifestPath); err != nil {
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH,
			cause:      err,
		}
	}
	policy, err := hostops.ReadPolicy(m)
	if err != nil {
		return nil, err
	}
	// A reviewed identity change updates the policy and systemd unit. The
	// manifest still records the original installation account.
	if reportv1.PrivilegeMode(policy.PrivilegeMode) != reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_ROOT {
		return nil, errors.New("legacy plugin tasks require the Agent service to be configured for root")
	}
	return hostops.ReadTrust(m)
}

func ReadLocalPolicy(m *hostops.Manifest, trust *hostops.Trust) (LocalPolicy, error) {
	value := LocalPolicy{AgentID: trust.AgentID, Service: m.ServiceName}
	err := hostops.ReadJSON(PolicyPath(m), &value, true)
	if errors.Is(err, os.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return LocalPolicy{}, err
	}
	if value.AgentID != trust.AgentID || value.Service != m.ServiceName || len(value.Grants) > MaxGrants {
		return LocalPolicy{}, errors.New("plugin approvals do not belong to this installation")
	}
	type approval struct {
		plugin, digest string
		task           pluginjob.TaskKey
	}
	seen := make(map[approval]bool, len(value.Grants))
	ids := make(map[string]bool, len(value.Grants))
	for _, grant := range value.Grants {
		task, _ := grant.RegisteredTask()
		key := approval{grant.PluginID, grant.SHA256, task.Key()}
		if err := ValidateGrant(grant); err != nil || seen[key] || ids[grant.ID] {
			return LocalPolicy{}, errors.New("invalid or duplicate plugin approval")
		}
		seen[key], ids[grant.ID] = true, true
	}
	return value, nil
}

func CheckSandbox(parent context.Context, m *hostops.Manifest) error {
	_, err := checkSandbox(parent, m)
	return err
}

func readHostToolFeaturesRaw(parent context.Context, m *hostops.Manifest) ([]string, error) {
	if m == nil {
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH,
			cause:      errors.New("missing service manifest"),
		}
	}
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH,
			cause:      err,
		}
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.HostTool, "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

func validateHostToolFeatures(features []string, err error) ([]string, error) {
	if err != nil {
		var diagErr *sandboxDiagnosticError
		if errors.As(err, &diagErr) {
			return nil, err
		}
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_HOST_TOOL_OUTDATED,
			cause:      errors.New("update the trusted komari-host tool before enabling plugin tasks"),
		}
	}
	if !slices.Contains(features, HostToolFeature) {
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_HOST_TOOL_OUTDATED,
			cause:      errors.New("update the trusted komari-host tool before enabling plugin tasks"),
		}
	}
	return features, nil
}

func SupportsPreparePlugin(parent context.Context, m *hostops.Manifest) bool {
	features, err := readHostToolFeaturesRaw(parent, m)
	return err == nil && slices.Contains(features, PluginPrepareFeature)
}

func hostToolFeatures(parent context.Context, m *hostops.Manifest) ([]string, error) {
	return validateHostToolFeatures(readHostToolFeaturesRaw(parent, m))
}

func checkSandboxSelfCheck(parent context.Context, m *hostops.Manifest) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	p, err := runSandbox(ctx, m, CheckCommand, cpuMounts, nil, 4096)
	if err != nil {
		return err
	}
	if p.buffer.String() != "sandbox-ready\n" {
		return &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_CHECK_FAILED,
			cause:      errors.New("plugin sandbox self-check returned an invalid response"),
		}
	}
	return nil
}

func checkSandbox(parent context.Context, m *hostops.Manifest) ([]string, error) {
	features, err := hostToolFeatures(parent, m)
	if err != nil {
		return nil, err
	}
	if err := checkSandboxSelfCheck(parent, m); err != nil {
		return nil, err
	}
	return features, nil
}

func CheckTaskSandbox(ctx context.Context, m *hostops.Manifest, task pluginjob.TaskKey) error {
	if task.Name == "host.exec" && task.Version == 1 {
		if _, err := HostTrust(m); err != nil {
			return err
		}
		features, err := hostToolFeatures(ctx, m)
		if err != nil {
			return err
		}
		if !slices.Contains(features, HostExecHostToolFeature) {
			return errors.New("the trusted komari-host tool does not support host.exec")
		}
		return nil
	}
	features, err := checkSandbox(ctx, m)
	if err != nil {
		return err
	}
	spec, ok := sandboxSpecs[task]
	if !ok || !slices.Contains(features, spec.feature) {
		return errors.New("the trusted komari-host tool does not support this task")
	}
	if check := runners[task].check; check != nil {
		return check(ctx, m)
	}
	return nil
}

func SandboxEgressApproved(m *hostops.Manifest) bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 || m == nil {
		return true
	}
	trust, err := HostTrust(m)
	if err != nil {
		return true
	}
	policy, err := ReadLocalPolicy(m, trust)
	if err != nil {
		return false
	}
	return !policy.DenySandboxEgress
}

// ProbeCapabilities inspects local host trust, sandbox health, and task
// capabilities in a single pass without repeating komari-host or bwrap probes.
func ProbeCapabilities(ctx context.Context, m *hostops.Manifest) CapabilitySnapshot {
	var rawFeatures []string
	var rawFeaturesErr error
	var featuresLoaded bool
	loadRawFeatures := func() ([]string, error) {
		if !featuresLoaded {
			rawFeatures, rawFeaturesErr = readHostToolFeaturesRaw(ctx, m)
			featuresLoaded = true
		}
		return rawFeatures, rawFeaturesErr
	}
	loadValidatedFeatures := func() ([]string, error) {
		raw, err := loadRawFeatures()
		return validateHostToolFeatures(raw, err)
	}

	var snap CapabilitySnapshot
	if m != nil && hostops.TrustedPath(m.HostTool) == nil {
		if raw, err := loadRawFeatures(); err == nil {
			snap.SupportsPreparePlugin = slices.Contains(raw, PluginPrepareFeature)
		}
	}

	if os.Getuid() != 0 || os.Geteuid() != 0 {
		snap.Availability = pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED
		if checkUnprivilegedSandbox(ctx) == nil {
			snap.Flags.SupportsSandboxExec = true
			snap.Flags.SandboxEgressApproved = true
		}
		return snap
	}

	trust, err := HostTrust(m)
	if err != nil {
		snap.Availability = pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED
		snap.SandboxDiagnostic = classifyHostSetupError(err)
		snap.SandboxDetail = SanitizeDiagnosticDetail(err)
		if checkUnprivilegedSandbox(ctx) == nil {
			snap.Flags.SupportsSandboxExec = true
			snap.Flags.SandboxEgressApproved = true
		}
		return snap
	}
	policy, err := ReadLocalPolicy(m, trust)
	if err != nil {
		snap.Availability = pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED
		snap.SandboxDiagnostic = classifyHostSetupError(err)
		snap.SandboxDetail = SanitizeDiagnosticDetail(err)
		if checkUnprivilegedSandbox(ctx) == nil {
			snap.Flags.SupportsSandboxExec = true
			snap.Flags.SandboxEgressApproved = true
		}
		return snap
	}
	snap.Flags.SandboxEgressDenied = policy.DenySandboxEgress
	snap.Flags.SandboxEgressApproved = !policy.DenySandboxEgress

	features, featErr := loadValidatedFeatures()
	if featErr != nil {
		if ctx.Err() == nil {
			log.Printf("Agent plugin sandbox self-check failed for %s: %v", m.ServiceName, featErr)
		}
		snap.Availability = pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE
		snap.SandboxDiagnostic = classifySandboxError(featErr)
		snap.SandboxDetail = SanitizeDiagnosticDetail(featErr)
		return snap
	}
	snap.Flags.SupportsHostExec = slices.Contains(features, HostExecHostToolFeature)

	if err := checkSandboxSelfCheck(ctx, m); err != nil {
		if ctx.Err() == nil {
			log.Printf("Agent plugin sandbox self-check failed for %s: %v", m.ServiceName, err)
		}
		snap.Availability = pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE
		snap.SandboxDiagnostic = classifySandboxError(err)
		snap.SandboxDetail = SanitizeDiagnosticDetail(err)
		// host.exec runs unsandboxed on hosts that may lack bwrap; keep its support
		// and SHA-256 grants visible without downgrading any sandboxed task.
		hostKey := pluginjob.TaskKey{Name: "host.exec", Version: 1}
		if snap.Flags.SupportsHostExec {
			snap.Trust = trust
			snap.Grants = slices.DeleteFunc(slices.Clone(policy.Grants), func(grant Grant) bool {
				task, _ := grant.RegisteredTask()
				return task.Key() != hostKey
			})
			snap.Supported = []pluginjob.TaskKey{hostKey}
			snap.TaskDiagnostics = []*pluginjobv1.TaskReadiness{
				{Task: hostKey.Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_READY},
			}
		}
		return snap
	}

	snap.Flags.SupportsSandboxExec = slices.Contains(features, SandboxExecHostToolFeature)
	keys := make([]pluginjob.TaskKey, 0, len(runners))
	for task := range runners {
		if def, _ := pluginjob.ByKey(task); def.PolicyTask {
			continue
		}
		keys = append(keys, task)
	}
	slices.SortFunc(keys, func(a, b pluginjob.TaskKey) int {
		if a.Name == b.Name {
			return cmp.Compare(a.Version, b.Version)
		}
		return strings.Compare(a.Name, b.Name)
	})
	var supported []pluginjob.TaskKey
	diagnostics := make([]*pluginjobv1.TaskReadiness, 0, len(keys))
	for _, task := range keys {
		runner := runners[task]
		if !slices.Contains(features, sandboxSpecs[task].feature) {
			diagnostics = append(diagnostics, &pluginjobv1.TaskReadiness{
				Task:       task.Ref(),
				Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_HOST_TOOL_OUTDATED,
				Detail:     SanitizeDiagnosticText("missing-feature:" + sandboxSpecs[task].feature),
			})
			continue
		}
		if runner.check != nil {
			if err := runner.check(ctx, m); err != nil {
				if ctx.Err() == nil {
					log.Printf("Agent plugin task %s@%d check failed for %s: %v", task.Name, task.Version, m.ServiceName, err)
				}
				diagnostics = append(diagnostics, &pluginjobv1.TaskReadiness{
					Task:       task.Ref(),
					Diagnostic: classifyTaskError(err),
					Detail:     SanitizeDiagnosticDetail(err),
				})
				continue
			}
		}
		supported = append(supported, task)
		diagnostics = append(diagnostics, &pluginjobv1.TaskReadiness{
			Task: task.Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_READY,
		})
	}
	grants := slices.DeleteFunc(slices.Clone(policy.Grants), func(grant Grant) bool {
		task, _ := grant.RegisteredTask()
		return !slices.Contains(supported, task.Key())
	})
	snap.Availability = pluginjobv1.Availability_AVAILABILITY_READY
	snap.Trust = trust
	snap.Grants = grants
	snap.Supported = supported
	snap.TaskDiagnostics = diagnostics
	return snap
}

func ReadCapabilityFlags(ctx context.Context, m *hostops.Manifest) CapabilityFlags {
	return ProbeCapabilities(ctx, m).Flags
}

func Availability(ctx context.Context, m *hostops.Manifest) (pluginjobv1.Availability, *hostops.Trust, []Grant, []pluginjob.TaskKey) {
	snap := ProbeCapabilities(ctx, m)
	return snap.Availability, snap.Trust, snap.Grants, snap.Supported
}

func AvailabilityWithDiagnostics(ctx context.Context, m *hostops.Manifest) (pluginjobv1.Availability, pluginjobv1.SandboxDiagnostic, string, *hostops.Trust, []Grant, []pluginjob.TaskKey, []*pluginjobv1.TaskReadiness) {
	snap := ProbeCapabilities(ctx, m)
	return snap.Availability, snap.SandboxDiagnostic, snap.SandboxDetail, snap.Trust, snap.Grants, snap.Supported, snap.TaskDiagnostics
}

type limitedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buffer.Len() {
		return 0, errors.New("sandbox output exceeds its limit")
	}
	return b.buffer.Write(p)
}

func runSandbox(ctx context.Context, m *hostops.Manifest, action string, mounts []string, input io.Reader, limit int) (*limitedBuffer, error) {
	return runSandboxWithFiles(ctx, m, action, mounts, input, limit, nil)
}

func runSandboxWithFiles(ctx context.Context, m *hostops.Manifest, action string, mounts []string, input io.Reader, limit int, files []*os.File) (*limitedBuffer, error) {
	return runSandboxWithFilesAndNetNS(ctx, m, action, mounts, input, limit, files, netns.None())
}

func runSandboxWithFilesAndNetNS(ctx context.Context, m *hostops.Manifest, action string, mounts []string, input io.Reader, limit int, files []*os.File, netNS netns.NsHandle) (*limitedBuffer, error) {
	bwrapPath, err := trustedBwrapPath()
	if err != nil {
		return nil, err
	}
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return nil, &sandboxDiagnosticError{
			diagnostic: pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNTRUSTED_PATH,
			cause:      errors.New("trusted plugin probe is missing"),
		}
	}
	var inputData []byte
	if input != nil {
		inputData, err = io.ReadAll(input)
		if err != nil {
			return nil, err
		}
	}
	output, err := runSandboxAttempt(ctx, bwrapPath, m.HostTool, action, mounts, inputData, limit, files, false, netNS)
	if err == nil || os.Geteuid() != 0 || classifySandboxError(err) != pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_USERNS_RESTRICTED {
		return output, err
	}
	// When unprivileged userns is restricted by AppArmor/kernel/container policy,
	// create IPC/PID/UTS/mount (and optional NET) namespaces as root and immediately drop to UID/GID
	// 65534 + NO_NEW_PRIVS + the identical seccomp filter inside /probe.
	return runSandboxAttempt(ctx, bwrapPath, m.HostTool, action, mounts, inputData, limit, files, true, netNS)
}

func sandboxBwrapArgs(hostTool, action string, mounts []string, rootFallback bool) []string {
	return sandboxBwrapArgsWithNetNS(hostTool, action, mounts, rootFallback, false)
}

func sandboxBwrapArgsWithNetNS(hostTool, action string, mounts []string, rootFallback, shareExistingNetNS bool) []string {
	var args []string
	if rootFallback {
		args = []string{"--unshare-ipc", "--unshare-pid"}
		if !shareExistingNetNS {
			args = append(args, "--unshare-net")
		}
		args = append(args,
			"--unshare-uts", "--die-with-parent", "--new-session", "--clearenv", "--chdir", "/",
			"--cap-drop", "ALL",
			"--cap-add", "CAP_SETUID",
			"--cap-add", "CAP_SETGID",
			"--cap-add", "CAP_SETPCAP",
			"--ro-bind", hostTool, "/probe",
		)
	} else {
		args = []string{"--unshare-user", "--unshare-ipc", "--unshare-pid"}
		if !shareExistingNetNS {
			args = append(args, "--unshare-net")
		}
		args = append(args,
			"--unshare-uts", "--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL", "--seccomp", "3",
			"--uid", "65534", "--gid", "65534", "--chdir", "/",
			"--ro-bind", hostTool, "/probe",
		)
	}
	args = append(args, mounts...)
	if rootFallback {
		args = append(args, "--remount-ro", "/", "--", "/probe", SandboxDropNobodyFlag, action)
	} else {
		args = append(args, "--remount-ro", "/", "--", "/probe", action)
	}
	return args
}

func startCmdInNetNS(cmd *exec.Cmd, target netns.NsHandle) error {
	if !target.IsOpen() {
		return cmd.Start()
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		origNS, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		defer origNS.Close()
		if err := netns.Set(target); err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		startErr := cmd.Start()
		if restoreErr := netns.Set(origNS); restoreErr != nil {
			// Never unlock an OS thread still attached to the child netns;
			// exiting while locked instructs Go to terminate that OS thread.
			if startErr == nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			done <- fmt.Errorf("restore host network namespace: %w", restoreErr)
			return
		}
		runtime.UnlockOSThread()
		done <- startErr
	}()
	return <-done
}

func runSandboxAttempt(ctx context.Context, bwrapPath, hostTool, action string, mounts []string, inputData []byte, limit int, files []*os.File, rootFallback bool, netNS netns.NsHandle) (*limitedBuffer, error) {
	filter, err := sandboxFilter()
	if err != nil {
		return nil, err
	}
	defer filter.Close()
	args := sandboxBwrapArgsWithNetNS(hostTool, action, mounts, rootFallback, netNS.IsOpen())
	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = append([]*os.File{filter}, files...)
	if !rootFallback {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
		}
	}
	cmd.WaitDelay = time.Second
	output := limitedBuffer{limit: limit}
	stderr := limitedBuffer{limit: 1024}
	if len(inputData) > 0 {
		cmd.Stdin = bytes.NewReader(inputData)
	}
	cmd.Stdout = &output
	cmd.Stderr = &stderr
	var runErr error
	if netNS.IsOpen() {
		if startErr := startCmdInNetNS(cmd, netNS); startErr != nil {
			return nil, fmt.Errorf("plugin probe sandbox could not start in isolated netns: %w", startErr)
		}
		runErr = cmd.Wait()
	} else {
		runErr = cmd.Run()
	}
	if runErr != nil {
		diagnostic := strings.TrimSpace(stderr.buffer.String())
		if strings.HasPrefix(diagnostic, "bwrap:") || strings.HasPrefix(diagnostic, "komari-host:") {
			return nil, fmt.Errorf("plugin probe sandbox could not run: %s", diagnostic)
		}
		return nil, fmt.Errorf("plugin probe sandbox could not run: %w", runErr)
	}
	return &output, nil
}

var cpuMounts = []string{"--ro-bind", "/proc/stat", "/stat"}

type taskRunner struct {
	run   func(context.Context, *hostops.Manifest, *pluginjobv1.PluginLease) (proto.Message, error)
	probe func(io.Writer) error
	check func(context.Context, *hostops.Manifest) error
}

var runners = map[pluginjob.TaskKey]taskRunner{
	{Name: "cpuSteal.sample", Version: 1}: {run: func(ctx context.Context, m *hostops.Manifest, _ *pluginjobv1.PluginLease) (proto.Message, error) {
		return runCPU(ctx, m)
	}, probe: probeCPU},
	{Name: "ipqa.readSnapshot", Version: 1}: {run: func(ctx context.Context, m *hostops.Manifest, _ *pluginjobv1.PluginLease) (proto.Message, error) {
		return runIPQA(ctx, m)
	}, probe: probeIPQA},
	{Name: "ipqa.readArchive", Version: 1}:  {run: runIPQAArchive, probe: probeIPQAArchive, check: checkIPQAArchive},
	{Name: "mediaUnlock.probe", Version: 1}: {run: runMediaUnlock, probe: probeMediaUnlock, check: checkMediaUnlock},
	{Name: "host.exec", Version: 1}:         {run: runHostExec},
}

func RunTask(ctx context.Context, m *hostops.Manifest, lease *pluginjobv1.PluginLease) (proto.Message, error) {
	task, registered := pluginjob.ByGrant(lease.GetGrant())
	runner, runnable := runners[task.Key()]
	if !registered || !runnable || !task.HasParameters(lease) {
		return nil, errors.New("unknown plugin task or mismatched parameters")
	}
	return runner.run(ctx, m, lease)
}

func runCPU(ctx context.Context, m *hostops.Manifest) (proto.Message, error) {
	output, err := runSandbox(ctx, m, ProbeCommand, cpuMounts, nil, 4096)
	if err != nil {
		return nil, err
	}
	var counters CPUCounters
	decoder := json.NewDecoder(&output.buffer)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&counters); err != nil || counters.Total == 0 || counters.Steal > counters.Total {
		return nil, errors.New("invalid sandbox probe result")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("sandbox probe returned trailing data")
	}
	return &pluginjobv1.CpuStealSampleResult{
		ObservedAt: timestamppb.Now(), TotalTicks: counters.Total, StealTicks: counters.Steal,
	}, nil
}

func SandboxProbeAsNobody(out io.Writer, action string) error {
	if err := dropSandboxPrivilegesFromFD(3); err != nil {
		return err
	}
	return SandboxProbe(out, action)
}

const (
	seccompSetModeFilter   = 1
	seccompFilterFlagTsync = 1
)

func dropSandboxPrivilegesFromFD(fd uintptr) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	filterFile := os.NewFile(fd, "seccomp")
	raw, readErr := io.ReadAll(io.LimitReader(filterFile, 4096))
	closeErr := filterFile.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return err
	}
	elemSize := int(unsafe.Sizeof(unix.SockFilter{}))
	if len(raw) == 0 || len(raw)%elemSize != 0 {
		return errors.New("invalid sandbox seccomp filter")
	}
	program := make([]unix.SockFilter, len(raw)/elemSize)
	if err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, program); err != nil {
		return err
	}
	// Clear capability bounding set across all Go OS threads before dropping UID/GID.
	for cap := uintptr(0); cap <= 63; cap++ {
		_, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, cap, 0)
		if errno == syscall.ENOTSUP {
			errno = 0
			if err := unix.Prctl(unix.PR_CAPBSET_DROP, cap, 0, 0, 0); err != nil {
				if errors.Is(err, unix.EINVAL) {
					break
				}
				return fmt.Errorf("drop bounding cap %d: %w", cap, err)
			}
			continue
		}
		if errno == unix.EINVAL {
			break
		}
		if errno != 0 {
			return fmt.Errorf("drop bounding cap %d: %w", cap, errno)
		}
	}
	// Go standard-library Setgroups/Setgid/Setuid synchronize credentials across
	// every OS thread (nptl setxid / AllThreadsSyscall) and zero capabilities.
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if err := syscall.Setgid(65534); err != nil {
		return fmt.Errorf("drop gid to nobody: %w", err)
	}
	if err := syscall.Setuid(65534); err != nil {
		return fmt.Errorf("drop uid to nobody: %w", err)
	}
	if os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		return errors.New("sandbox privilege drop did not transition to nobody")
	}
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); errno != 0 && errno != syscall.ENOTSUP {
		return fmt.Errorf("set NO_NEW_PRIVS across threads: %w", errno)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set NO_NEW_PRIVS: %w", err)
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(program)),
		Filter: &program[0],
	}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, seccompSetModeFilter, seccompFilterFlagTsync, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
		return fmt.Errorf("install TSYNC seccomp filter: %w", errno)
	}
	runtime.KeepAlive(program)
	runtime.KeepAlive(&fprog)
	if nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || nnp != 1 {
		return errors.New("sandbox NO_NEW_PRIVS verification failed")
	}
	return nil
}

func SandboxProbe(out io.Writer, action string) error {
	if os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		return errors.New("sandbox probe requires the isolated user and group")
	}
	if action == CheckCommand {
		if _, err := readSandboxCPU(); err != nil {
			return err
		}
		if _, err := os.Stat("/proc"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("sandbox unexpectedly exposes /proc")
		}
		if err := unix.Unshare(unix.CLONE_NEWUSER); !errors.Is(err, unix.EPERM) {
			return errors.New("sandbox does not prohibit nested user namespaces")
		}
		_, err := io.WriteString(out, "sandbox-ready\n")
		return err
	}
	for task, runner := range runners {
		if sandboxSpecs[task].command == action && runner.probe != nil {
			return runner.probe(out)
		}
	}
	if action == SandboxExecCommand {
		return probeSandboxExec(out, false)
	}
	if action == SandboxExecNetCommand {
		return probeSandboxExec(out, true)
	}
	return errors.New("unknown sandbox probe command")
}

func probeCPU(out io.Writer) error {
	result, err := readSandboxCPU()
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func readSandboxCPU() (CPUCounters, error) {
	f, err := os.Open("/stat")
	if err != nil {
		return CPUCounters{}, err
	}
	defer f.Close()
	return ReadCPU(f)
}
