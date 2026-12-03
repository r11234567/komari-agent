package pluginprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"golang.org/x/sys/unix"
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

// HostTrust uses the same protected installation and pins as Rescue Helper.
func HostTrust(m *hostops.Manifest) (*hostops.Trust, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || m == nil || m.ServiceUser != "root" ||
		m.InitSystem != "systemd" || !hostops.ValidService(m.ServiceName) {
		return nil, errors.New("plugin tasks require a root Linux systemd Agent")
	}
	if err := hostops.TrustedPath(m.ManifestPath); err != nil {
		return nil, err
	}
	if _, err := hostops.ReadPolicy(m); err != nil {
		return nil, err
	}
	// The pinned ServiceUser records the non-root account used for demotion.
	// The running identity and the trusted manifest establish root eligibility.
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
	seen := make(map[string]bool, len(value.Grants))
	for _, grant := range value.Grants {
		if err := ValidateGrant(grant); err != nil || seen[grant.ID] {
			return LocalPolicy{}, errors.New("invalid or duplicate plugin approval")
		}
		seen[grant.ID] = true
	}
	return value, nil
}

func CheckSandbox(parent context.Context, m *hostops.Manifest) error {
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.HostTool, "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil || !slices.Contains(strings.Fields(string(out)), HostToolFeature) {
		return errors.New("update the trusted komari-host tool before enabling plugin tasks")
	}
	p, err := runSandbox(ctx, m, CheckCommand)
	if err != nil {
		return err
	}
	if p.buffer.String() != "sandbox-ready\n" {
		return errors.New("plugin sandbox self-check returned an invalid response")
	}
	return nil
}

func Availability(ctx context.Context, m *hostops.Manifest) (pluginjobv1.Availability, *hostops.Trust, []Grant) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, nil, nil
	}
	trust, err := HostTrust(m)
	if err != nil {
		return pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED, nil, nil
	}
	policy, err := ReadLocalPolicy(m, trust)
	if err != nil {
		return pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED, nil, nil
	}
	if err := CheckSandbox(ctx, m); err != nil {
		return pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE, nil, nil
	}
	return pluginjobv1.Availability_AVAILABILITY_READY, trust, policy.Grants
}

type limitedBuffer struct {
	buffer bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > 4096-b.buffer.Len() {
		return 0, errors.New("sandbox output exceeds its limit")
	}
	return b.buffer.Write(p)
}

func runSandbox(ctx context.Context, m *hostops.Manifest, action string) (*limitedBuffer, error) {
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
		"--ro-bind", m.HostTool, "/probe", "--ro-bind", "/proc/stat", "/stat",
		"--remount-ro", "/", "--", "/probe", action,
	}
	cmd := exec.CommandContext(ctx, bwrap, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{filter}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
	}
	cmd.WaitDelay = time.Second
	var output limitedBuffer
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, errors.New("plugin probe sandbox could not run")
	}
	return &output, nil
}

func RunCPU(ctx context.Context, m *hostops.Manifest) (CPUCounters, error) {
	output, err := runSandbox(ctx, m, ProbeCommand)
	if err != nil {
		return CPUCounters{}, err
	}
	var counters CPUCounters
	decoder := json.NewDecoder(&output.buffer)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&counters); err != nil || counters.Total == 0 || counters.Steal > counters.Total {
		return CPUCounters{}, errors.New("invalid sandbox probe result")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return CPUCounters{}, errors.New("sandbox probe returned trailing data")
	}
	return counters, nil
}

func SandboxProbe(out io.Writer, action string) error {
	if os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		return errors.New("sandbox probe requires the isolated user and group")
	}
	f, err := os.Open("/stat")
	if err != nil {
		return err
	}
	defer f.Close()
	result, err := ReadCPU(f)
	if err != nil {
		return err
	}
	if action == CheckCommand {
		if _, err := os.Stat("/proc"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("sandbox unexpectedly exposes /proc")
		}
		if err := unix.Unshare(unix.CLONE_NEWUSER); !errors.Is(err, unix.EPERM) {
			return errors.New("sandbox does not prohibit nested user namespaces")
		}
		_, err := io.WriteString(out, "sandbox-ready\n")
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
