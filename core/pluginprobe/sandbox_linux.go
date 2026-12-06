package pluginprobe

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const bwrap = "/usr/bin/bwrap"

type LocalPolicy struct {
	AgentID string  `json:"agent_id"`
	Service string  `json:"service_id"`
	Grants  []Grant `json:"grants"`
}

func PolicyPath(m *hostops.Manifest) string {
	return filepath.Join(filepath.Dir(m.HostPolicyFile), m.ServiceName+".plugin-jobs.json")
}

func CapabilityPaths(m *hostops.Manifest) []string {
	return []string{m.ManifestPath, m.HostPolicyFile, hostops.TrustPath(m), m.HostTool, bwrap,
		PolicyPath(m), mediaUnlockPolicyPath(m), filepath.Join(filepath.Dir(m.HostTool), mediaUnlockExecutable)}
}

// HostTrust uses the same protected installation and pins as Rescue Helper.
func HostTrust(m *hostops.Manifest) (*hostops.Trust, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errors.New("legacy plugin tasks require root")
	}
	if m == nil || m.InitSystem != "systemd" || !hostops.ValidService(m.ServiceName) {
		return nil, errors.New("legacy plugin tasks require a managed Linux systemd Agent")
	}
	if err := hostops.TrustedPath(m.ManifestPath); err != nil {
		return nil, err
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

func checkSandbox(parent context.Context, m *hostops.Manifest) ([]string, error) {
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.HostTool, "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	features := strings.Fields(string(out))
	if err != nil || !slices.Contains(features, HostToolFeature) {
		return nil, errors.New("update the trusted komari-host tool before enabling plugin tasks")
	}
	p, err := runSandbox(ctx, m, CheckCommand, cpuMounts, nil, 4096)
	if err != nil {
		return nil, err
	}
	if p.buffer.String() != "sandbox-ready\n" {
		return nil, errors.New("plugin sandbox self-check returned an invalid response")
	}
	return features, nil
}

func CheckTaskSandbox(ctx context.Context, m *hostops.Manifest, task pluginjob.TaskKey) error {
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

func Availability(ctx context.Context, m *hostops.Manifest) (pluginjobv1.Availability, *hostops.Trust, []Grant, []pluginjob.TaskKey) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, nil, nil, nil
	}
	trust, err := HostTrust(m)
	if err != nil {
		return pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED, nil, nil, nil
	}
	policy, err := ReadLocalPolicy(m, trust)
	if err != nil {
		return pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED, nil, nil, nil
	}
	features, err := checkSandbox(ctx, m)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("Agent plugin sandbox self-check failed for %s: %v", m.ServiceName, err)
		}
		return pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE, nil, nil, nil
	}
	var supported []pluginjob.TaskKey
	for task, runner := range runners {
		if slices.Contains(features, sandboxSpecs[task].feature) {
			if runner.check != nil && runner.check(ctx, m) != nil {
				continue
			}
			supported = append(supported, task)
		}
	}
	slices.SortFunc(supported, func(a, b pluginjob.TaskKey) int {
		if a.Name == b.Name {
			return cmp.Compare(a.Version, b.Version)
		}
		return strings.Compare(a.Name, b.Name)
	})
	grants := slices.DeleteFunc(policy.Grants, func(grant Grant) bool {
		task, _ := grant.RegisteredTask()
		return !slices.Contains(supported, task.Key())
	})
	return pluginjobv1.Availability_AVAILABILITY_READY, trust, grants, supported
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
	if err := hostops.TrustedPath(bwrap); err != nil {
		return nil, errors.New("trusted bubblewrap executable is missing")
	}
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return nil, errors.New("trusted plugin probe is missing")
	}
	filter, err := sandboxFilter()
	if err != nil {
		return nil, err
	}
	defer filter.Close()
	args := []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts",
		"--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL", "--seccomp", "3",
		"--uid", "65534", "--gid", "65534", "--chdir", "/",
		"--ro-bind", m.HostTool, "/probe",
	}
	args = append(args, mounts...)
	args = append(args, "--remount-ro", "/", "--", "/probe", action)
	cmd := exec.CommandContext(ctx, bwrap, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = append([]*os.File{filter}, files...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
	}
	cmd.WaitDelay = time.Second
	output := limitedBuffer{limit: limit}
	stderr := limitedBuffer{limit: 1024}
	cmd.Stdin = input
	cmd.Stdout = &output
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		diagnostic := strings.TrimSpace(stderr.buffer.String())
		if strings.HasPrefix(diagnostic, "bwrap:") || strings.HasPrefix(diagnostic, "komari-host:") {
			return nil, fmt.Errorf("plugin probe sandbox could not run: %s", diagnostic)
		}
		return nil, fmt.Errorf("plugin probe sandbox could not run: %w", err)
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
		if sandboxSpecs[task].command == action {
			return runner.probe(out)
		}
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
