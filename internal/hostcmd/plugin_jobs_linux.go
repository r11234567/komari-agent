package hostcmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	"github.com/r11234567/komari-proto/pluginjob"
)

const komariBwrapAppArmorPath = "/etc/apparmor.d/komari-bwrap"
const komariBwrapAppArmorProfile = `# Managed by komari-host setup-plugin-sandbox
abi <abi/4.0>,
include <tunables/global>

profile komari-bwrap /{usr/,}bin/bwrap flags=(unconfined) {
  userns,
}
`

func trustedBwrapInstalled() bool {
	for _, path := range []string{"/usr/bin/bwrap", "/bin/bwrap"} {
		if _, err := os.Lstat(path); err == nil {
			return true
		}
	}
	return false
}

const systemBwrapAppArmorPath = "/etc/apparmor.d/bwrap"

func ensureBwrapAppArmorProfile(ctx context.Context, out io.Writer) error {
	restrict, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	if err != nil || strings.TrimSpace(string(restrict)) != "1" {
		return nil
	}
	if err := hostops.TrustedPath("/etc/apparmor.d"); err != nil {
		return err
	}
	loadProfile := func(profilePath string) error {
		if err := hostops.TrustedPath("/usr/sbin/apparmor_parser"); err != nil {
			return fmt.Errorf("apparmor_parser unavailable for %s: %w", profilePath, err)
		}
		cmd := exec.CommandContext(ctx, "/usr/sbin/apparmor_parser", "-r", profilePath)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("reload AppArmor profile %s: %w", profilePath, err)
		}
		return nil
	}
	// On Ubuntu 24.04+, the distribution may already ship /etc/apparmor.d/bwrap
	// covering /{usr/,}bin/bwrap. Avoid creating a colliding komari-bwrap profile
	// with an overlapping attachment path when the system profile already allows userns.
	if _, statErr := os.Lstat(systemBwrapAppArmorPath); statErr == nil {
		if sysData, readErr := os.ReadFile(systemBwrapAppArmorPath); readErr == nil && strings.Contains(string(sysData), "userns") {
			if existing, err := os.ReadFile(komariBwrapAppArmorPath); err == nil && strings.Contains(string(existing), "komari-host") {
				_ = os.Remove(komariBwrapAppArmorPath)
			}
			return loadProfile(systemBwrapAppArmorPath)
		}
	}
	existing, readErr := os.ReadFile(komariBwrapAppArmorPath)
	if readErr != nil || string(existing) != komariBwrapAppArmorProfile {
		if err := hostops.AtomicWrite(komariBwrapAppArmorPath, []byte(komariBwrapAppArmorProfile), 0o644); err != nil {
			return err
		}
	}
	return loadProfile(komariBwrapAppArmorPath)
}

func ensurePluginSandboxReady(ctx context.Context, m *hostops.Manifest, out io.Writer) error {
	if !trustedBwrapInstalled() {
		if err := installPluginSandboxPackage(ctx, out); err != nil {
			return err
		}
	}
	if err := ensureBwrapAppArmorProfile(ctx, out); err != nil {
		return err
	}
	return pluginprobe.CheckSandbox(ctx, m)
}

func setupPluginSandbox(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("setup-plugin-sandbox", flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("manifest", "", "protected systemd manifest")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("provide --manifest from a direct SSH session")
	}
	m, err := hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	if _, err := pluginprobe.HostTrust(m); err != nil {
		return err
	}
	if _, _, err := authenticateOperator(m); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := ensurePluginSandboxReady(ctx, m, out); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Plugin sandbox self-check passed.")
	return err
}

func denySandboxEgress(args []string, out io.Writer) error {
	return authorizeSandboxEgress(append([]string{"-revoke"}, args...), out)
}

func authorizeSandboxEgress(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("authorize-sandbox-egress", flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("manifest", "", "protected systemd manifest")
	revoke := flags.Bool("revoke", false, "revoke node-wide sandboxed network egress")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("provide --manifest from a direct SSH session")
	}
	m, err := hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	trust, err := pluginprobe.HostTrust(m)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Agent %s · sandbox network egress · revoke=%t\n", trust.AgentID, *revoke); err != nil {
		return err
	}
	if _, _, err := authenticateOperator(m); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err = hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	currentTrust, err := pluginprobe.HostTrust(m)
	if err != nil {
		return err
	}
	if currentTrust.AgentID != trust.AgentID || currentTrust.ServiceID != trust.ServiceID {
		return errors.New("Agent identity changed during approval")
	}
	policy, err := pluginprobe.ReadLocalPolicy(m, currentTrust)
	if err != nil {
		return err
	}
	if !*revoke {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := ensurePluginSandboxReady(ctx, m, out); err != nil {
			return err
		}
	}
	policy.AllowSandboxEgress = !*revoke
	policy.DenySandboxEgress = *revoke
	if err := hostops.WriteJSON(pluginprobe.PolicyPath(m), policy, 0600); err != nil {
		return err
	}
	if *revoke {
		_, err = fmt.Fprintln(out, "Node sandbox network egress disabled (deny_sandbox_egress=true).")
	} else {
		_, err = fmt.Fprintln(out, "Node sandbox network egress enabled.")
	}
	return err
}

func installPluginSandboxPackage(ctx context.Context, out io.Writer) error {
	type pkgInstall struct {
		path string
		prep []string
		args []string
	}
	for _, candidate := range []pkgInstall{
		{path: "/usr/bin/apt-get", prep: []string{"update"}, args: []string{"-y", "--no-install-recommends", "install", "bubblewrap"}},
		{path: "/usr/bin/dnf", args: []string{"-y", "install", "bubblewrap"}},
		{path: "/usr/bin/yum", args: []string{"-y", "install", "bubblewrap"}},
		{path: "/sbin/apk", args: []string{"add", "--no-cache", "bubblewrap"}},
		{path: "/usr/bin/apk", args: []string{"add", "--no-cache", "bubblewrap"}},
		{path: "/usr/bin/pacman", args: []string{"-Sy", "--noconfirm", "bubblewrap"}},
		{path: "/usr/bin/zypper", args: []string{"--non-interactive", "install", "bubblewrap"}},
	} {
		command, err := filepath.EvalSymlinks(candidate.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := hostops.TrustedPath(command); err != nil {
			return err
		}
		env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
		run := func(argv []string) error {
			cmd := exec.CommandContext(ctx, command, argv...)
			cmd.Env = env
			cmd.Stdout, cmd.Stderr = out, out
			return cmd.Run()
		}
		if runErr := run(candidate.args); runErr != nil {
			if len(candidate.prep) > 0 {
				if prepErr := run(candidate.prep); prepErr == nil {
					return run(candidate.args)
				}
			}
			return runErr
		}
		return nil
	}
	return errors.New("install bubblewrap from the distribution package manager and retry")
}

func buildPluginJobGrants(pluginID, digest string, keys []pluginjob.TaskKey) ([]pluginprobe.Grant, error) {
	grants := make([]pluginprobe.Grant, 0, len(keys))
	for _, key := range keys {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, fmt.Errorf("generate plugin grant id: %w", err)
		}
		grant := pluginprobe.Grant{PluginID: pluginID, SHA256: digest, TaskName: key.Name, TaskVersion: key.Version, ID: hex.EncodeToString(id[:])}
		if err := pluginprobe.ValidateGrant(grant); err != nil {
			return nil, err
		}
		grants = append(grants, grant)
	}
	return grants, nil
}

func applyPluginJobGrants(policy pluginprobe.LocalPolicy, pluginID, digest string, keys []pluginjob.TaskKey, grants []pluginprobe.Grant, revoke bool) (pluginprobe.LocalPolicy, error) {
	matches := func(prior pluginprobe.Grant) bool {
		if prior.PluginID != pluginID {
			return false
		}
		if revoke {
			priorTask, _ := prior.RegisteredTask()
			return prior.SHA256 == digest && slices.Contains(keys, priorTask.Key())
		}
		// Automatically prune older digests of the same plugin so upgrades do not
		// accumulate stale entries against MaxGrants (128).
		if prior.SHA256 != digest {
			return true
		}
		priorTask, _ := prior.RegisteredTask()
		return slices.Contains(keys, priorTask.Key())
	}
	policy.Grants = slices.DeleteFunc(policy.Grants, matches)
	if !revoke {
		if len(policy.Grants)+len(grants) > pluginprobe.MaxGrants {
			return pluginprobe.LocalPolicy{}, errors.New("too many local plugin approvals")
		}
		policy.Grants = append(policy.Grants, grants...)
	}
	return policy, nil
}

func parseTaskRefs(taskName string, version uint, taskRefs []string) ([]pluginjob.TaskKey, error) {
	keys := make([]pluginjob.TaskKey, 0, max(1, len(taskRefs)))
	for _, raw := range taskRefs {
		name, rawVersion, found := strings.Cut(raw, "@")
		number, err := strconv.ParseUint(rawVersion, 10, 32)
		key := pluginjob.TaskKey{Name: name, Version: uint32(number)}
		if _, registered := pluginjob.ByKey(key); !found || err != nil || !registered || slices.Contains(keys, key) {
			return nil, errors.New("provide a unique registered task in name@version form")
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		key := pluginjob.TaskKey{Name: taskName, Version: uint32(version)}
		if _, ok := pluginjob.ByKey(key); !ok || uint64(version) > uint64(^uint32(0)) {
			return nil, errors.New("provide a registered --task and --version")
		}
		keys = append(keys, key)
	} else if taskName != "" || version != 1 {
		return nil, errors.New("use either --task and --version or --task-ref")
	}
	return keys, nil
}

func commitPluginJobGrants(m *hostops.Manifest, initialTrust *hostops.Trust, pluginID, digest string, keys []pluginjob.TaskKey, grants []pluginprobe.Grant, revoke bool) error {
	currentTrust, err := pluginprobe.HostTrust(m)
	if err != nil {
		return err
	}
	if currentTrust.AgentID != initialTrust.AgentID || currentTrust.ServiceID != initialTrust.ServiceID {
		return errors.New("Agent identity changed during approval")
	}
	policy, err := pluginprobe.ReadLocalPolicy(m, currentTrust)
	if err != nil {
		return err
	}
	policy, err = applyPluginJobGrants(policy, pluginID, digest, keys, grants, revoke)
	if err != nil {
		return err
	}
	if !revoke {
		for _, key := range keys {
			if err := pluginprobe.CheckTaskSandbox(context.Background(), m, key); err != nil {
				return fmt.Errorf("%s@%d: %w", key.Name, key.Version, err)
			}
		}
	}
	return hostops.WriteJSON(pluginprobe.PolicyPath(m), policy, 0600)
}

func authorizePluginJob(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("authorize-plugin-job", flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("manifest", "", "protected systemd manifest")
	pluginID := flags.String("plugin", "", "plugin short name")
	digest := flags.String("sha256", "", "approved package SHA-256")
	taskName := flags.String("task", "", "registered task name")
	version := flags.Uint("version", 1, "task schema version")
	revoke := flags.Bool("revoke", false, "revoke this package and the listed tasks")
	var rawRefs []string
	flags.Func("task-ref", "registered task in name@version form, repeatable", func(raw string) error {
		rawRefs = append(rawRefs, raw)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("provide --manifest, --plugin, --sha256 and a registered --task or --task-ref from a direct SSH session")
	}
	keys, err := parseTaskRefs(*taskName, *version, rawRefs)
	if err != nil {
		return err
	}
	var grantKeys []pluginjob.TaskKey
	for _, k := range keys {
		if def, _ := pluginjob.ByKey(k); !def.PolicyTask {
			grantKeys = append(grantKeys, k)
		}
	}
	grants, err := buildPluginJobGrants(*pluginID, *digest, grantKeys)
	if err != nil {
		return err
	}
	m, err := hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	trust, err := pluginprobe.HostTrust(m)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Agent %s · plugin %s · SHA-256 %s · revoke=%t\n", trust.AgentID, *pluginID, *digest, *revoke); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := fmt.Fprintf(out, "  %s@%d\n", key.Name, key.Version); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(keys, func(k pluginjob.TaskKey) bool { return k.Name == "host.exec" }) {
		if _, err := fmt.Fprintln(out, "HIGH RISK WARNING: host.exec@1 runs unsandboxed commands directly on this host, strictly pinned to this package SHA-256."); err != nil {
			return err
		}
	}
	if _, _, err := authenticateOperator(m); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err = hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	if err := commitPluginJobGrants(m, trust, *pluginID, *digest, keys, grants, *revoke); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Local plugin authorization updated.")
	return err
}

func preparePlugin(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("prepare-plugin", flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("manifest", "", "protected systemd manifest")
	pluginID := flags.String("plugin", "", "plugin short name")
	digest := flags.String("sha256", "", "approved package SHA-256")
	taskName := flags.String("task", "", "registered task name")
	version := flags.Uint("version", 1, "task schema version")
	mediaPreset := flags.String("media-preset", "", "initialize missing media unlock policy (ai, streaming, all)")
	arm := flags.String("arm", "", "32-bit ARM release variant (5, 6 or 7)")
	offline := flags.String("file", "", "absolute path to the offline MediaUnlockTest binary")
	ipqaSource := flags.String("ipqa-source", "", "absolute path to the IPQA data directory")
	ipqaTimer := flags.String("ipqa-timer", "install", "IPQA sync timer action (install or none)")
	allowSandboxEgress := flags.Bool("allow-sandbox-egress", false, "authorize node-wide sandboxed network egress (Tier 1)")
	var rawRefs []string
	flags.Func("task-ref", "registered task in name@version form, repeatable", func(raw string) error {
		rawRefs = append(rawRefs, raw)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("provide --manifest, --plugin, --sha256 and --task/--task-ref from a direct SSH session")
	}
	if *offline != "" && (!filepath.IsAbs(*offline) || filepath.Clean(*offline) != *offline) {
		return errors.New("provide an absolute path to the MediaUnlockTest release file")
	}
	if *mediaPreset != "" && len(pluginprobe.MediaUnlockPreset(*mediaPreset)) == 0 {
		return errors.New("supported MediaUnlockTest presets: ai, streaming, all")
	}
	if *ipqaSource != "" && (!filepath.IsAbs(*ipqaSource) || filepath.Clean(*ipqaSource) != *ipqaSource || *ipqaSource == "/" || strings.ContainsAny(*ipqaSource, "\r\n\x00")) {
		return errors.New("provide a valid absolute path for --ipqa-source")
	}
	if *ipqaTimer != "install" && *ipqaTimer != "none" {
		return errors.New("--ipqa-timer must be install or none")
	}
	keys, err := parseTaskRefs(*taskName, *version, rawRefs)
	if err != nil {
		return err
	}
	var grantKeys []pluginjob.TaskKey
	for _, k := range keys {
		if def, _ := pluginjob.ByKey(k); !def.PolicyTask {
			grantKeys = append(grantKeys, k)
		}
	}
	grants, err := buildPluginJobGrants(*pluginID, *digest, grantKeys)
	if err != nil {
		return err
	}
	m, err := hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	trust, err := pluginprobe.HostTrust(m)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Preparing Agent %s · plugin %s · SHA-256 %s\n", trust.AgentID, *pluginID, *digest); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := fmt.Fprintf(out, "  %s@%d\n", key.Name, key.Version); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(keys, func(k pluginjob.TaskKey) bool { return k.Name == "host.exec" }) {
		if _, err := fmt.Fprintln(out, "HIGH RISK WARNING: host.exec@1 runs unsandboxed commands directly on this host, strictly pinned to this package SHA-256."); err != nil {
			return err
		}
	}
	if _, _, err := authenticateOperator(m); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err = hostops.ReadManifest(*path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if *allowSandboxEgress || slices.ContainsFunc(keys, func(k pluginjob.TaskKey) bool { return k.Name != "host.exec" }) {
		if err := ensurePluginSandboxReady(ctx, m, out); err != nil {
			return err
		}
	}
	needsMedia := slices.ContainsFunc(keys, func(k pluginjob.TaskKey) bool { return k.Name == "mediaUnlock.probe" })
	if needsMedia {
		if err := applyMediaUnlockInstall(ctx, m, *arm, *offline, *mediaPreset, out); err != nil {
			return err
		}
	}
	needsIPQA := slices.ContainsFunc(keys, func(k pluginjob.TaskKey) bool { return k.Name == "ipqa.readArchive" })
	if needsIPQA && *ipqaSource != "" {
		timerAction := ""
		if *ipqaTimer == "install" {
			timerAction = "install"
		}
		if err := applyIPQAExportSync(m, *ipqaSource, timerAction, out); err != nil {
			return err
		}
	}
	needsSandboxExecNet := *allowSandboxEgress || slices.ContainsFunc(keys, func(k pluginjob.TaskKey) bool { return k.Name == "sandbox.execNet" })
	if needsSandboxExecNet {
		policy, err := pluginprobe.ReadLocalPolicy(m, trust)
		if err != nil {
			return err
		}
		if enableSandboxEgressPolicy(&policy) {
			if err := hostops.WriteJSON(pluginprobe.PolicyPath(m), policy, 0600); err != nil {
				return err
			}
		}
	}
	if len(grantKeys) > 0 {
		if err := commitPluginJobGrants(m, trust, *pluginID, *digest, grantKeys, grants, false); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(out, "Plugin prepared and locally authorized.")
	return err
}

func enableSandboxEgressPolicy(policy *pluginprobe.LocalPolicy) bool {
	if policy == nil || (policy.AllowSandboxEgress && !policy.DenySandboxEgress) {
		return false
	}
	policy.AllowSandboxEgress = true
	policy.DenySandboxEgress = false
	return true
}
