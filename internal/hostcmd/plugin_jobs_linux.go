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
	revoke := flags.Bool("revoke", false, "revoke this package and task")
	if err := flags.Parse(args); err != nil {
		return err
	}
	task, ok := pluginjob.ByKey(pluginjob.TaskKey{Name: *taskName, Version: uint32(*version)})
	if flags.NArg() != 0 || *path == "" || uint64(*version) > uint64(^uint32(0)) || !ok {
		return errors.New("provide --manifest, --plugin, --sha256 and a registered --task from a direct SSH session")
	}
	var id [16]byte
	rand.Read(id[:])
	grant := pluginprobe.Grant{PluginID: *pluginID, SHA256: *digest, TaskName: task.Name, TaskVersion: task.Version, ID: hex.EncodeToString(id[:])}
	if err := pluginprobe.ValidateGrant(grant); err != nil {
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
	if _, err := fmt.Fprintf(out, "Agent %s · plugin %s · SHA-256 %s · %s v%d · revoke=%t\n", trust.AgentID, grant.PluginID, grant.SHA256, task.Name, task.Version, *revoke); err != nil {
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
	trust, err = pluginprobe.HostTrust(m)
	if err != nil {
		return err
	}
	policy, err := pluginprobe.ReadLocalPolicy(m, trust)
	if err != nil {
		return err
	}
	matches := func(prior pluginprobe.Grant) bool {
		priorTask, _ := prior.RegisteredTask()
		return prior.PluginID == grant.PluginID && prior.SHA256 == grant.SHA256 && priorTask.Key() == task.Key()
	}
	policy.Grants = slices.DeleteFunc(policy.Grants, matches)
	if !*revoke {
		if len(policy.Grants) >= pluginprobe.MaxGrants {
			return errors.New("too many local plugin approvals")
		}
		if err := pluginprobe.CheckTaskSandbox(context.Background(), m, task.Key()); err != nil {
			return err
		}
		policy.Grants = append(policy.Grants, grant)
	}
	if err := hostops.WriteJSON(pluginprobe.PolicyPath(m), policy, 0600); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Local plugin authorization updated.")
	return err
}
