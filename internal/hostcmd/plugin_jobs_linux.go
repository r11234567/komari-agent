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
	if _, err := authenticate(true); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := os.Lstat("/usr/bin/bwrap"); errors.Is(err, os.ErrNotExist) {
		if err := installPluginSandboxPackage(ctx, out); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := pluginprobe.CheckSandbox(ctx, m); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Plugin sandbox self-check passed.")
	return err
}

func installPluginSandboxPackage(ctx context.Context, out io.Writer) error {
	for _, candidate := range []struct {
		path string
		args []string
	}{
		{"/usr/bin/apt-get", []string{"-y", "--no-install-recommends", "install", "bubblewrap"}},
		{"/usr/bin/dnf", []string{"-y", "install", "bubblewrap"}},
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
		cmd := exec.CommandContext(ctx, command, candidate.args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
		cmd.Stdout, cmd.Stderr = out, out
		return cmd.Run()
	}
	return errors.New("install bubblewrap from the distribution package manager and retry")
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
	var keys []pluginjob.TaskKey
	flags.Func("task-ref", "registered task in name@version form, repeatable", func(raw string) error {
		name, rawVersion, found := strings.Cut(raw, "@")
		number, err := strconv.ParseUint(rawVersion, 10, 32)
		key := pluginjob.TaskKey{Name: name, Version: uint32(number)}
		if _, registered := pluginjob.ByKey(key); !found || err != nil || !registered || slices.Contains(keys, key) {
			return errors.New("provide a unique registered task in name@version form")
		}
		keys = append(keys, key)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("provide --manifest, --plugin, --sha256 and a registered --task or --task-ref from a direct SSH session")
	}
	if len(keys) == 0 {
		key := pluginjob.TaskKey{Name: *taskName, Version: uint32(*version)}
		if _, ok := pluginjob.ByKey(key); !ok || uint64(*version) > uint64(^uint32(0)) {
			return errors.New("provide a registered --task and --version")
		}
		keys = append(keys, key)
	} else if *taskName != "" || *version != 1 {
		return errors.New("use either --task and --version or --task-ref")
	}
	grants := make([]pluginprobe.Grant, 0, len(keys))
	for _, key := range keys {
		var id [16]byte
		rand.Read(id[:])
		grant := pluginprobe.Grant{PluginID: *pluginID, SHA256: *digest, TaskName: key.Name, TaskVersion: key.Version, ID: hex.EncodeToString(id[:])}
		if err := pluginprobe.ValidateGrant(grant); err != nil {
			return err
		}
		grants = append(grants, grant)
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
	if _, err := authenticate(true); err != nil {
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
	matches := func(prior pluginprobe.Grant) bool {
		priorTask, _ := prior.RegisteredTask()
		return prior.PluginID == *pluginID && prior.SHA256 == *digest && slices.Contains(keys, priorTask.Key())
	}
	policy.Grants = slices.DeleteFunc(policy.Grants, matches)
	if !*revoke {
		if len(policy.Grants)+len(grants) > pluginprobe.MaxGrants {
			return errors.New("too many local plugin approvals")
		}
		for _, key := range keys {
			if err := pluginprobe.CheckTaskSandbox(context.Background(), m, key); err != nil {
				return fmt.Errorf("%s@%d: %w", key.Name, key.Version, err)
			}
		}
		policy.Grants = append(policy.Grants, grants...)
	}
	if err := hostops.WriteJSON(pluginprobe.PolicyPath(m), policy, 0600); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Local plugin authorization updated.")
	return err
}
