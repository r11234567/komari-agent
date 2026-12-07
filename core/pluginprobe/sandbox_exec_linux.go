//go:build linux

package pluginprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	SandboxExecChildFlag     = "--sandbox-exec-child"
	SandboxExecNetRunnerFlag = "--sandbox-exec-net-runner"

	defaultSandboxExecTimeout          = 30 * time.Second
	maxSandboxExecWireBytes            = 512 << 10
	sandboxExecTmpfsLimit              = "33554432" // 32 MiB
	sandboxExecScratchLimit      int64 = 64 << 20   // 64 MiB per-plugin soft budget
	sandboxExecScratchAge              = 7 * 24 * time.Hour
	sandboxExecRlimitFsize             = 64 << 20  // 64 MiB (accommodates MediaUnlockTest)
	sandboxExecRlimitData              = 512 << 20 // 512 MiB data/heap cap (avoids breaking Go mmap reserve)
	sandboxExecRlimitNofile            = 512
	sandboxExecRlimitNproc             = 128
	sandboxExecRlimitNprocShared       = 256
	sandboxExecMinCPU                  = 10
	sandboxExecDefaultCPU              = 60
	sandboxExecMaxCPU                  = 180
	sandboxExecCPUEnv                  = "KOMARI_SANDBOX_CPU_SECS"
	sandboxExecRunEgressMax            = 32 << 20  // 32 MiB per exec call
	sandboxExecHourEgressMax           = 256 << 20 // 256 MiB rolling hourly budget per node
	sandboxExecTunnelBytes             = sandboxExecRunEgressMax
)

var errEgressBudgetExceeded = errors.New("sandbox egress bandwidth budget exceeded")

type scratchScopeEntry struct {
	mu     sync.Mutex
	active int
}

var scratchScopes sync.Map // map[string]*scratchScopeEntry

func scratchScopeLock(scope string) *scratchScopeEntry {
	actual, _ := scratchScopes.LoadOrStore(scope, &scratchScopeEntry{})
	return actual.(*scratchScopeEntry)
}

type sandboxExecInput struct {
	Command        string `json:"command"`
	TimeoutSeconds uint32 `json:"timeout_seconds"`
	Nonce          string `json:"nonce,omitempty"`
}

type sandboxExecProbeOutput struct {
	ExitCode  int32  `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out,omitempty"`
}

// execOutputCapture bounds combined stdout+stderr to pluginjob.MaxExecOutputBytes.
type execOutputCapture struct {
	mu        sync.Mutex
	remaining int
	truncated bool
	stdout    bytes.Buffer
	stderr    bytes.Buffer
}

func newExecOutputCapture(limit int) *execOutputCapture {
	return &execOutputCapture{remaining: limit}
}

func (c *execOutputCapture) writeTo(buf *bytes.Buffer, p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.remaining <= 0 {
		if len(p) > 0 {
			c.truncated = true
		}
		return len(p), nil
	}
	if len(p) > c.remaining {
		_, _ = buf.Write(p[:c.remaining])
		c.remaining = 0
		c.truncated = true
		return len(p), nil
	}
	_, _ = buf.Write(p)
	c.remaining -= len(p)
	return len(p), nil
}

func (c *execOutputCapture) stdoutWriter() io.Writer {
	return writerFunc(func(p []byte) (int, error) { return c.writeTo(&c.stdout, p) })
}

func (c *execOutputCapture) stderrWriter() io.Writer {
	return writerFunc(func(p []byte) (int, error) { return c.writeTo(&c.stderr, p) })
}

func (c *execOutputCapture) finalize() (stdout, stderr string, truncated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stdout = strings.ToValidUTF8(c.stdout.String(), "\uFFFD")
	stderr = strings.ToValidUTF8(c.stderr.String(), "\uFFFD")
	truncated = c.truncated
	for len(stdout)+len(stderr) > pluginjob.MaxExecOutputBytes {
		truncated = true
		excess := len(stdout) + len(stderr) - pluginjob.MaxExecOutputBytes
		if len(stderr) >= len(stdout) {
			stderr = trimUTF8Suffix(stderr, len(stderr)-excess)
		} else {
			stdout = trimUTF8Suffix(stdout, len(stdout)-excess)
		}
	}
	return stdout, stderr, truncated
}

func trimUTF8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func sandboxExecMounts(scratchDir string, extraMounts []string) []string {
	var args []string
	addPath := func(path string) {
		info, err := os.Lstat(path)
		if err != nil {
			return
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(path); err == nil {
				args = append(args, "--symlink", target, path)
			}
			return
		}
		args = append(args, "--ro-bind", path, path)
	}
	if info, err := os.Stat("/usr"); err == nil && info.IsDir() {
		args = append(args, "--ro-bind", "/usr", "/usr")
	}
	for _, sysPath := range []string{"/bin", "/sbin", "/lib", "/lib64", "/lib32"} {
		addPath(sysPath)
	}
	for _, etcPath := range []string{
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
		"/etc/alternatives",
		"/etc/os-release",
		"/etc/ssl/certs",
		"/etc/ssl/cert.pem",
		"/etc/pki/tls/certs",
		"/etc/ca-certificates",
		"/etc/ca-certificates.conf",
		"/usr/share/ca-certificates",
	} {
		addPath(etcPath)
	}
	for _, virtualPath := range []string{
		"/proc/stat",
		"/proc/meminfo",
		"/proc/uptime",
		"/proc/cpuinfo",
		"/proc/loadavg",
		"/sys/class/net",
		"/sys/devices/system/cpu",
	} {
		if _, err := os.Stat(virtualPath); err == nil {
			args = append(args, "--ro-bind", virtualPath, virtualPath)
		}
	}
	for _, devPath := range []string{"/dev/null", "/dev/zero", "/dev/urandom"} {
		if _, err := os.Stat(devPath); err == nil {
			args = append(args, "--dev-bind", devPath, devPath)
		}
	}
	if scratchDir != "" {
		args = append(args, "--bind", scratchDir, "/tmp")
	} else {
		args = append(args, "--size", sandboxExecTmpfsLimit, "--tmpfs", "/tmp")
	}
	args = append(args, extraMounts...)
	args = append(args,
		"--setenv", "PATH", "/tmp/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv", "HOME", "/tmp",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "LC_ALL", "C",
		"--setenv", "LANG", "C",
	)
	return args
}

func isNoExecDir(path string) bool {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return false
	}
	return stat.Flags&unix.ST_NOEXEC != 0
}

func validScratchScope(scope string) bool {
	if scope == "" || len(scope) > 64 {
		return false
	}
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLower && !isDigit {
				return false
			}
			continue
		}
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func acquireSandboxScratch(scope string) (string, error) {
	if scope == "" {
		return "", nil
	}
	entry := scratchScopeLock(scope)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.active++
	dir, err := prepareSandboxScratchDir(scope, entry.active == 1)
	if err != nil {
		entry.active--
		return "", err
	}
	return dir, nil
}

func releaseSandboxScratch(scope, dir string) {
	if scope == "" {
		return
	}
	entry := scratchScopeLock(scope)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.active > 0 {
		entry.active--
	}
	if entry.active == 0 && dir != "" {
		enforceScratchBudget(dir, sandboxExecScratchLimit)
	}
}

func trustedScratchBase(path string, isRoot bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("sandbox scratch base must be a real directory")
	}
	if info.Mode().Perm()&0022 != 0 {
		return errors.New("sandbox scratch base has unsafe write permissions")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("sandbox scratch base has unexpected owner")
	}
	_ = isRoot
	return nil
}

func prepareSandboxScratchDir(scope string, runCleanup bool) (string, error) {
	if scope == "" {
		return "", nil
	}
	if !validScratchScope(scope) {
		return "", errors.New("invalid sandbox scratch scope")
	}
	isRoot := os.Geteuid() == 0
	dirPerm := os.FileMode(0700)
	candidates := []string{filepath.Join(os.TempDir(), fmt.Sprintf("komari-sandbox-%d", os.Geteuid()))}
	if isRoot {
		dirPerm = 0755
		candidates = []string{"/var/lib/komari-sandbox", "/run/komari-sandbox", "/tmp/komari-sandbox"}
	}
	var base string
	for _, candidate := range candidates {
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(candidate, dirPerm); err != nil {
				continue
			}
		}
		if err := trustedScratchBase(candidate, isRoot); err != nil {
			continue
		}
		base = candidate
		if !isNoExecDir(candidate) {
			break
		}
	}
	if base == "" {
		return "", errors.New("could not prepare sandbox scratch directory")
	}
	dir := filepath.Join(base, scope)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", errors.New("sandbox scratch path is invalid")
		}
	} else if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	if isRoot {
		if err := os.Chown(dir, 65534, 65534); err != nil {
			return "", err
		}
	}
	_ = os.Chmod(dir, 0700)
	if runCleanup {
		enforceScratchBudget(dir, sandboxExecScratchLimit)
	}
	return dir, nil
}

func enforceScratchBudget(root string, maxBytes int64) {
	if root == "" || maxBytes <= 0 {
		return
	}
	type fileItem struct {
		path    string
		size    int64
		modTime time.Time
	}
	cutoff := time.Now().Add(-sandboxExecScratchAge)
	var items []fileItem
	var total int64
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || path == root {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			_ = os.Remove(path)
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		// Use inode change time (ctime) for expiry so archives extracted with
		// older upstream mtime (e.g. tar -xzf / curl -R) are never evicted immediately.
		ctime := info.ModTime()
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			ctime = time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
		}
		if ctime.Before(cutoff) {
			_ = os.Remove(path)
			return nil
		}
		items = append(items, fileItem{path: path, size: info.Size(), modTime: info.ModTime()})
		total += info.Size()
		return nil
	})
	if total <= maxBytes {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].modTime.Before(items[j].modTime)
	})
	for _, item := range items {
		if total <= maxBytes {
			break
		}
		if os.Remove(item.path) == nil {
			total -= item.size
		}
	}
}

func CheckOfflineSandbox(parent context.Context, m *hostops.Manifest) error {
	if os.Geteuid() == 0 && m != nil {
		if _, err := checkSandbox(parent, m); err != nil {
			return err
		}
		features, err := hostToolFeatures(parent, m)
		if err != nil {
			return err
		}
		if !slicesContains(features, SandboxExecHostToolFeature) {
			return errors.New("trusted komari-host lacks sandbox.exec support")
		}
		return nil
	}
	return checkUnprivilegedSandbox(parent)
}

func checkUnprivilegedSandbox(parent context.Context) error {
	bwrapPath, err := trustedBwrapPath()
	if err != nil {
		return err
	}
	filter, err := sandboxFilter()
	if err != nil {
		return err
	}
	defer filter.Close()
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	args := []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts",
		"--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL", "--seccomp", "3",
		"--chdir", "/",
	}
	args = append(args, sandboxExecMounts("", nil)...)
	args = append(args, "--remount-ro", "/", "--", "/bin/sh", "-c", "true")
	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{filter}
	return cmd.Run()
}

func slicesContains(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func sandboxExportMounts(names []string, exports map[string]string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if len(names) > pluginjob.MaxExecExportNames {
		return nil, errors.New("too many requested exports")
	}
	seen := make(map[string]struct{}, len(names))
	mounts := []string{"--dir", "/exports"}
	for _, name := range names {
		if !pluginjob.ValidExportName(name) {
			return nil, fmt.Errorf("invalid export name %q", name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate export name %q", name)
		}
		seen[name] = struct{}{}
		dir := exports[name]
		if dir == "" {
			return nil, fmt.Errorf("export %q is not configured", name)
		}
		root, err := OpenProbeExport(dir)
		if err != nil {
			return nil, fmt.Errorf("export %q is unavailable: %w", name, err)
		}
		root.Close()
		cleanDir := filepath.Clean(dir)
		mountDest := "/exports/" + name
		mounts = append(mounts, "--ro-bind", cleanDir, mountDest,
			"--setenv", "KOMARI_EXPORT_"+exportEnvSuffix(name), mountDest)
		if name == "ipqa" {
			mounts = append(mounts,
				"--ro-bind", cleanDir, "/tmp/.ipqa",
				"--setenv", "IPQA_DIR", mountDest,
			)
		}
	}
	return mounts, nil
}

func exportEnvSuffix(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' {
			b.WriteByte(c - ('a' - 'A'))
		} else if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func trustedCAPath() (string, error) {
	for _, path := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil && hostops.TrustedPath(resolved) == nil {
			return resolved, nil
		}
	}
	return "", &taskDiagnosticError{
		diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_CA_BUNDLE,
		cause:      errors.New("no trusted certificate bundle for the media unlock probe"),
	}
}

func RunSandboxExec(parent context.Context, m *hostops.Manifest, pluginID string, req *pluginjobv1.SandboxExecRequest, allowNetwork bool, exports map[string]string) (*pluginjobv1.SandboxExecResult, error) {
	if req == nil || strings.TrimSpace(req.Command) == "" {
		return nil, errors.New("sandbox command is required")
	}
	scope := pluginjob.NormalizeScratchScope(pluginID)
	if scope == "" {
		return nil, errors.New("sandbox plugin identity is required")
	}
	timeout := defaultSandboxExecTimeout
	if req.TimeoutSeconds > 0 {
		secs := min(req.TimeoutSeconds, uint32(pluginjob.MaxExecTimeoutSeconds))
		timeout = time.Duration(secs) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout+2*time.Second)
	defer cancel()

	exportMounts, err := sandboxExportMounts(req.ExportNames, exports)
	if err != nil {
		return nil, err
	}
	scratchDir, err := acquireSandboxScratch(scope)
	if err != nil {
		return nil, err
	}
	defer releaseSandboxScratch(scope, scratchDir)
	mounts := sandboxExecMounts(scratchDir, exportMounts)

	if allowNetwork {
		if os.Geteuid() == 0 && m != nil && hostops.TrustedPath(m.HostTool) == nil {
			return runSandboxExecNetwork(ctx, m, req.Command, uint32(timeout.Seconds()), timeout, mounts)
		}
		return runSandboxExecNetworkUnprivileged(ctx, parent, req.Command, uint32(timeout.Seconds()), timeout, mounts)
	}
	if os.Geteuid() == 0 && m != nil && hostops.TrustedPath(m.HostTool) == nil {
		return runSandboxExecHostTool(ctx, m, req.Command, uint32(timeout.Seconds()), mounts)
	}
	return runSandboxExecUnprivileged(ctx, parent, req.Command, timeout, mounts)
}

func runSandboxExecHostTool(ctx context.Context, m *hostops.Manifest, command string, timeoutSeconds uint32, mounts []string) (*pluginjobv1.SandboxExecResult, error) {
	encoded, err := json.Marshal(sandboxExecInput{Command: command, TimeoutSeconds: timeoutSeconds})
	if err != nil {
		return nil, err
	}
	output, err := runSandboxWithFiles(ctx, m, SandboxExecCommand, mounts, bytes.NewReader(encoded), maxSandboxExecWireBytes, nil)
	if err != nil {
		return nil, err
	}
	return decodeSandboxExecOutput(output.buffer.Bytes())
}

func runSandboxExecNetwork(ctx context.Context, m *hostops.Manifest, command string, timeoutSeconds uint32, timeout time.Duration, baseMounts []string) (*pluginjobv1.SandboxExecResult, error) {
	caPath, err := trustedCAPath()
	if err != nil {
		return nil, err
	}
	if tnet, netErr := startSandboxTransparentNet(ctx, timeout); netErr == nil {
		defer tnet.Close()
		encoded, err := json.Marshal(sandboxExecInput{Command: command, TimeoutSeconds: timeoutSeconds})
		if err != nil {
			return nil, err
		}
		mounts := append(slicesClone(baseMounts), tnet.Mounts()...)
		mounts = append(mounts,
			"--ro-bind", caPath, "/ca.pem",
			"--setenv", "SSL_CERT_FILE", "/ca.pem",
			"--setenv", "CURL_CA_BUNDLE", "/ca.pem",
			"--setenv", "REQUESTS_CA_BUNDLE", "/ca.pem",
			"--setenv", "NODE_EXTRA_CA_CERTS", "/ca.pem",
		)
		output, err := runSandboxWithFilesAndNetNS(ctx, m, SandboxExecCommand, mounts, bytes.NewReader(encoded), maxSandboxExecWireBytes, nil, tnet.ns)
		if err != nil {
			return nil, err
		}
		return decodeSandboxExecOutput(output.buffer.Bytes())
	}

	broker, err := startSandboxEgressBroker(ctx, timeout)
	if err != nil {
		return nil, err
	}
	defer broker.Close()
	encoded, err := json.Marshal(sandboxExecInput{Command: command, TimeoutSeconds: timeoutSeconds, Nonce: broker.nonce})
	if err != nil {
		return nil, err
	}
	mounts := append(slicesClone(baseMounts),
		"--ro-bind", caPath, "/ca.pem",
		"--ro-bind", broker.socketPath, "/egress.sock",
		"--setenv", "SSL_CERT_FILE", "/ca.pem",
		"--setenv", "CURL_CA_BUNDLE", "/ca.pem",
		"--setenv", "REQUESTS_CA_BUNDLE", "/ca.pem",
		"--setenv", "NODE_EXTRA_CA_CERTS", "/ca.pem",
	)
	output, err := runSandboxWithFiles(ctx, m, SandboxExecNetCommand, mounts, bytes.NewReader(encoded), maxSandboxExecWireBytes, nil)
	if err != nil {
		return nil, err
	}
	return decodeSandboxExecOutput(output.buffer.Bytes())
}

func runSandboxExecNetworkUnprivileged(outerCtx, parent context.Context, command string, timeoutSeconds uint32, timeout time.Duration, baseMounts []string) (*pluginjobv1.SandboxExecResult, error) {
	bwrapPath, err := trustedBwrapPath()
	if err != nil {
		return nil, err
	}
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable for sandbox network runner: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	filter, err := sandboxFilter()
	if err != nil {
		return nil, err
	}
	defer filter.Close()
	caPath, err := trustedCAPath()
	if err != nil {
		return nil, err
	}
	broker, err := startSandboxEgressBroker(outerCtx, timeout)
	if err != nil {
		return nil, err
	}
	defer broker.Close()
	encoded, err := json.Marshal(sandboxExecInput{Command: command, TimeoutSeconds: timeoutSeconds, Nonce: broker.nonce})
	if err != nil {
		return nil, err
	}

	args := []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts",
		"--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL", "--seccomp", "3",
		"--chdir", "/",
		"--ro-bind", exePath, "/probe",
		"--ro-bind", caPath, "/ca.pem",
		"--ro-bind", broker.socketPath, "/egress.sock",
	}
	args = append(args, baseMounts...)
	args = append(args, "--remount-ro", "/", "--", "/probe", SandboxExecNetRunnerFlag)

	cmd := exec.CommandContext(outerCtx, bwrapPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{filter}
	cmd.Stdin = bytes.NewReader(encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = time.Second
	output := limitedBuffer{limit: maxSandboxExecWireBytes}
	stderr := limitedBuffer{limit: 4096}
	cmd.Stdout = &output
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(parent.Err(), context.Canceled) {
			return nil, parent.Err()
		}
		diagnostic := strings.TrimSpace(stderr.buffer.String())
		if diagnostic != "" {
			return nil, fmt.Errorf("plugin probe sandbox could not run: %s", diagnostic)
		}
		return nil, fmt.Errorf("plugin probe sandbox could not run: %w", err)
	}
	return decodeSandboxExecOutput(output.buffer.Bytes())
}

func slicesClone(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func runSandboxExecUnprivileged(outerCtx, parent context.Context, command string, timeout time.Duration, baseMounts []string) (*pluginjobv1.SandboxExecResult, error) {
	bwrapPath, err := trustedBwrapPath()
	if err != nil {
		return nil, err
	}
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable for sandbox child: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	filter, err := sandboxFilter()
	if err != nil {
		return nil, err
	}
	defer filter.Close()
	ctx, cancel := context.WithTimeout(outerCtx, timeout)
	defer cancel()

	cpuSecs := sandboxExecCPUSeconds(timeout)
	args := []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts",
		"--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL", "--seccomp", "3",
		"--chdir", "/",
		"--ro-bind", exePath, "/probe",
		"--setenv", sandboxExecCPUEnv, strconv.Itoa(cpuSecs),
	}
	args = append(args, baseMounts...)
	args = append(args, "--remount-ro", "/", "--", "/probe", SandboxExecChildFlag, command)

	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{filter}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = time.Second
	capture := newExecOutputCapture(pluginjob.MaxExecOutputBytes)
	cmd.Stdout = capture.stdoutWriter()
	cmd.Stderr = capture.stderrWriter()

	runErr := cmd.Run()
	if errors.Is(parent.Err(), context.Canceled) {
		return nil, parent.Err()
	}
	exitCode := int32(0)
	timedOut := false
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		exitCode = 124
		timedOut = true
	} else if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return nil, runErr
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			exitCode = int32(ws.ExitStatus())
		} else {
			exitCode = 1
		}
	}
	stdout, stderr, truncated := capture.finalize()
	return &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   exitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   timedOut,
	}, nil
}

func decodeSandboxExecOutput(data []byte) (*pluginjobv1.SandboxExecResult, error) {
	var parsed sandboxExecProbeOutput
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("invalid sandbox execution output: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("sandbox execution probe returned trailing data")
	}
	stdout := strings.ToValidUTF8(parsed.Stdout, "\uFFFD")
	stderr := strings.ToValidUTF8(parsed.Stderr, "\uFFFD")
	truncated := parsed.Truncated
	for len(stdout)+len(stderr) > pluginjob.MaxExecOutputBytes {
		truncated = true
		excess := len(stdout) + len(stderr) - pluginjob.MaxExecOutputBytes
		if len(stderr) >= len(stdout) {
			stderr = trimUTF8Suffix(stderr, len(stderr)-excess)
		} else {
			stdout = trimUTF8Suffix(stdout, len(stdout)-excess)
		}
	}
	return &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   parsed.ExitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   parsed.TimedOut,
	}, nil
}

func setClampedRlimit(resource int, limit uint64) error {
	var cur unix.Rlimit
	if err := unix.Getrlimit(resource, &cur); err != nil {
		return err
	}
	if cur.Max != unix.RLIM_INFINITY && cur.Max < limit {
		limit = cur.Max
	}
	return unix.Setrlimit(resource, &unix.Rlimit{Cur: limit, Max: limit})
}

func sandboxExecCPUSeconds(timeout time.Duration) int {
	secs := int(timeout.Seconds()) + 10
	if secs < sandboxExecMinCPU {
		return sandboxExecMinCPU
	}
	if secs > sandboxExecMaxCPU {
		return sandboxExecMaxCPU
	}
	return secs
}

func ExecSandboxNetRunner(out io.Writer) error {
	return probeSandboxExec(out, true)
}

// ExecSandboxChild enforces kernel resource limits via setrlimit and immediately
// replaces the process image with /bin/sh -c <command> via SYS_EXECVE.
func ExecSandboxChild(command string) error {
	if strings.TrimSpace(command) == "" || len(command) > pluginjob.MaxExecCommandBytes || strings.ContainsRune(command, '\x00') {
		return errors.New("invalid sandbox command")
	}
	cpuSecs := uint64(sandboxExecDefaultCPU)
	if raw := strings.TrimSpace(os.Getenv(sandboxExecCPUEnv)); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= sandboxExecMinCPU && parsed <= sandboxExecMaxCPU {
			cpuSecs = uint64(parsed)
		}
	}
	childEnv := make([]string, 0, len(os.Environ()))
	prefix := sandboxExecCPUEnv + "="
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		childEnv = append(childEnv, kv)
	}
	runtime.LockOSThread()
	pathPtr, err := syscall.BytePtrFromString("/bin/sh")
	if err != nil {
		return err
	}
	argvPtrs, err := syscall.SlicePtrFromStrings([]string{"/bin/sh", "-c", command})
	if err != nil {
		return err
	}
	envPtrs, err := syscall.SlicePtrFromStrings(childEnv)
	if err != nil {
		return err
	}
	if err := setClampedRlimit(unix.RLIMIT_CPU, cpuSecs); err != nil {
		return fmt.Errorf("set RLIMIT_CPU: %w", err)
	}
	if err := setClampedRlimit(unix.RLIMIT_FSIZE, sandboxExecRlimitFsize); err != nil {
		return fmt.Errorf("set RLIMIT_FSIZE: %w", err)
	}
	if err := setClampedRlimit(unix.RLIMIT_CORE, 0); err != nil {
		return fmt.Errorf("set RLIMIT_CORE: %w", err)
	}
	if err := setClampedRlimit(unix.RLIMIT_NOFILE, sandboxExecRlimitNofile); err != nil {
		return fmt.Errorf("set RLIMIT_NOFILE: %w", err)
	}
	nproc := uint64(sandboxExecRlimitNproc)
	if os.Geteuid() != 65534 {
		nproc = sandboxExecRlimitNprocShared
	}
	if err := setClampedRlimit(unix.RLIMIT_NPROC, nproc); err != nil {
		return fmt.Errorf("set RLIMIT_NPROC: %w", err)
	}
	// Limit writable heap/data mappings while allowing Go and runtime mmaps to reserve virtual address space.
	if err := setClampedRlimit(unix.RLIMIT_DATA, sandboxExecRlimitData); err != nil {
		return fmt.Errorf("set RLIMIT_DATA: %w", err)
	}
	_, _, errno := unix.RawSyscall(
		unix.SYS_EXECVE,
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&argvPtrs[0])),
		uintptr(unsafe.Pointer(&envPtrs[0])),
	)
	runtime.KeepAlive(pathPtr)
	runtime.KeepAlive(argvPtrs)
	runtime.KeepAlive(envPtrs)
	return errno
}

func preservedSandboxEnv(environ []string) []string {
	var kept []string
	for _, kv := range environ {
		if strings.HasPrefix(kv, "IPQA_DIR=") || strings.HasPrefix(kv, "KOMARI_EXPORT_") ||
			strings.HasPrefix(kv, "SSL_CERT_FILE=") || strings.HasPrefix(kv, "CURL_CA_BUNDLE=") ||
			strings.HasPrefix(kv, "REQUESTS_CA_BUNDLE=") || strings.HasPrefix(kv, "NODE_EXTRA_CA_CERTS=") {
			kept = append(kept, kv)
		}
	}
	return kept
}

func probeSandboxExec(out io.Writer, allowNetwork bool) error {
	var input sandboxExecInput
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, int64(pluginjob.MaxExecParameterBytes)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || strings.TrimSpace(input.Command) == "" || len(input.Command) > pluginjob.MaxExecCommandBytes {
		return errors.New("invalid sandbox execution input")
	}
	if allowNetwork && (len(input.Nonce) < 26 || len(input.Nonce) > 128) {
		return errors.New("missing egress broker nonce")
	}
	timeout := defaultSandboxExecTimeout
	if input.TimeoutSeconds > 0 && input.TimeoutSeconds <= pluginjob.MaxExecTimeoutSeconds {
		timeout = time.Duration(input.TimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var networkEnv []string
	if allowNetwork {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer listener.Close()
		go forwardSandboxEgressConnections(listener, input.Nonce, 0)

		listenerV4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer listenerV4.Close()
		go forwardSandboxEgressConnections(listenerV4, input.Nonce, 4)

		listenerV6, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer listenerV6.Close()
		go forwardSandboxEgressConnections(listenerV6, input.Nonce, 6)

		httpProxy := "http://" + listener.Addr().String()
		socksProxy := "socks5h://" + listener.Addr().String()
		networkEnv = []string{
			"SSL_CERT_FILE=/ca.pem",
			"CURL_CA_BUNDLE=/ca.pem",
			"REQUESTS_CA_BUNDLE=/ca.pem",
			"NODE_EXTRA_CA_CERTS=/ca.pem",
			"HTTP_PROXY=" + httpProxy,
			"http_proxy=" + httpProxy,
			"HTTPS_PROXY=" + httpProxy,
			"https_proxy=" + httpProxy,
			"ALL_PROXY=" + socksProxy,
			"all_proxy=" + socksProxy,
			"KOMARI_HTTP_PROXY_V4=http://" + listenerV4.Addr().String(),
			"KOMARI_SOCKS_PROXY_V4=socks5h://" + listenerV4.Addr().String(),
			"KOMARI_HTTP_PROXY_V6=http://" + listenerV6.Addr().String(),
			"KOMARI_SOCKS_PROXY_V6=socks5h://" + listenerV6.Addr().String(),
		}
	}

	cmd := exec.CommandContext(ctx, "/probe", SandboxExecChildFlag, input.Command)
	cmd.Dir = "/tmp"
	env := []string{
		"PATH=/tmp/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"LC_ALL=C",
		"LANG=C",
		sandboxExecCPUEnv + "=" + strconv.Itoa(sandboxExecCPUSeconds(timeout)),
	}
	env = append(env, preservedSandboxEnv(os.Environ())...)
	env = append(env, networkEnv...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = time.Second

	capture := newExecOutputCapture(pluginjob.MaxExecOutputBytes)
	cmd.Stdout = capture.stdoutWriter()
	cmd.Stderr = capture.stderrWriter()

	err := cmd.Run()
	exitCode := int32(0)
	timedOut := false
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		exitCode = 124
		timedOut = true
	} else if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return err
		}
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			exitCode = int32(ws.ExitStatus())
		} else {
			exitCode = 1
		}
	}
	stdout, stderr, truncated := capture.finalize()
	return json.NewEncoder(out).Encode(sandboxExecProbeOutput{
		ExitCode:  exitCode,
		Stdout:    stdout,
		Stderr:    stderr,
		Truncated: truncated,
		TimedOut:  timedOut,
	})
}

func forwardSandboxEgressConnections(listener net.Listener, nonce string, family byte) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			upstream, err := net.DialTimeout("unix", "/egress.sock", time.Second)
			if err != nil {
				return
			}
			defer upstream.Close()
			_ = upstream.SetWriteDeadline(time.Now().Add(time.Second))
			header := make([]byte, len(nonce)+1)
			copy(header, nonce)
			header[len(nonce)] = family
			if _, err := upstream.Write(header); err != nil {
				return
			}
			_ = upstream.SetWriteDeadline(time.Time{})
			copyMediaUnlockTunnel(conn, upstream)
		}()
	}
}

type egressHourlyTracker struct {
	mu          sync.Mutex
	windowStart time.Time
	used        int64
}

var sandboxHourlyEgress egressHourlyTracker

func (t *egressHourlyTracker) consume(n int64) bool {
	if n <= 0 {
		return true
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.windowStart.IsZero() || now.Sub(t.windowStart) >= time.Hour {
		t.windowStart = now
		t.used = 0
	}
	if t.used+n > sandboxExecHourEgressMax {
		return false
	}
	t.used += n
	return true
}

type sandboxEgressBudget struct {
	runUsed *atomic.Int64
	hourly  *egressHourlyTracker
}

func (b *sandboxEgressBudget) consume(n int64) bool {
	if n <= 0 {
		return true
	}
	if b != nil && b.runUsed != nil {
		if b.runUsed.Add(n) > sandboxExecRunEgressMax {
			return false
		}
	}
	if b != nil && b.hourly != nil {
		if !b.hourly.consume(n) {
			return false
		}
	}
	return true
}

type sandboxEgressBroker struct {
	socketPath string
	nonce      string
	stop       context.CancelFunc
	close      func()
	budget     *sandboxEgressBudget
}

func (b *sandboxEgressBroker) Close() {
	b.stop()
	b.close()
}

func startSandboxEgressBroker(parent context.Context, timeout time.Duration) (*sandboxEgressBroker, error) {
	if timeout <= 0 {
		timeout = defaultSandboxExecTimeout
	}
	connDeadline := timeout + 5*time.Second
	isRoot := os.Geteuid() == 0
	dirParent := ""
	if isRoot {
		dirParent = "/run"
	}
	dir, err := os.MkdirTemp(dirParent, "komari-egress-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "egress.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = os.Remove(dir)
		return nil, err
	}
	cleanup := func() {
		_ = listener.Close()
		_ = os.Remove(path)
		_ = os.Remove(dir)
	}
	if isRoot {
		if err := os.Chown(dir, 0, 65534); err != nil {
			cleanup()
			return nil, err
		}
		if err := os.Chmod(dir, 0710); err != nil {
			cleanup()
			return nil, err
		}
		if err := os.Chown(path, 0, 65534); err != nil {
			cleanup()
			return nil, err
		}
		if err := os.Chmod(path, 0660); err != nil {
			cleanup()
			return nil, err
		}
	} else {
		if err := os.Chmod(dir, 0700); err != nil {
			cleanup()
			return nil, err
		}
		if err := os.Chmod(path, 0600); err != nil {
			cleanup()
			return nil, err
		}
	}
	ctx, stop := context.WithCancel(parent)
	nonce := rand.Text()
	budget := &sandboxEgressBudget{runUsed: &atomic.Int64{}, hourly: &sandboxHourlyEgress}
	broker := &sandboxEgressBroker{socketPath: path, nonce: nonce, stop: stop, close: cleanup, budget: budget}
	go func() {
		slots := make(chan struct{}, maxSandboxEgressTunnels)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					defer conn.Close()
					defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
					_ = conn.SetDeadline(time.Now().Add(time.Second))
					hdr := make([]byte, len(nonce)+1)
					if _, err := io.ReadFull(conn, hdr); err != nil || subtle.ConstantTimeCompare(hdr[:len(nonce)], []byte(nonce)) != 1 {
						return
					}
					family := hdr[len(nonce)]
					if family != 0 && family != 4 && family != 6 {
						return
					}
					serveSandboxEgressConn(ctx, conn, connDeadline, family, budget)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return broker, nil
}

func serveSandboxEgressConn(ctx context.Context, conn net.Conn, connDeadline time.Duration, family byte, budget *sandboxEgressBudget) {
	_ = conn.SetDeadline(time.Now().Add(connDeadline))
	br := bufio.NewReaderSize(conn, 8192)
	peek, err := br.Peek(1)
	if err != nil {
		return
	}
	if peek[0] == 5 {
		serveSandboxSOCKS5(ctx, conn, br, family, budget)
		return
	}
	serveSandboxHTTPProxy(ctx, conn, br, family, budget)
}

func serveSandboxSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader, family byte, budget *sandboxEgressBudget) {
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:2]); err != nil || hdr[0] != 5 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil || !bytes.Contains(methods, []byte{0}) {
		_, _ = conn.Write([]byte{5, 0xff})
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(br, hdr[:4]); err != nil || hdr[0] != 5 || hdr[1] != 1 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(ip).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(br, size[:]); err != nil || size[0] == 0 {
			return
		}
		name := make([]byte, size[0])
		if _, err := io.ReadFull(br, name); err != nil {
			return
		}
		host = strings.TrimSuffix(string(name), ".")
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(ip).String()
	default:
		_, _ = conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	upstream, err := dialPublicEgress(ctx, host, port, family)
	if err != nil {
		code := byte(4)
		if errors.Is(err, errProbePolicy) {
			code = 2
		}
		_, _ = conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	defer context.AfterFunc(ctx, func() { _ = upstream.Close() })()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	copyTunnelBuffered(conn, br, upstream, budget)
}

func serveSandboxHTTPProxy(ctx context.Context, conn net.Conn, br *bufio.Reader, family byte, budget *sandboxEgressBudget) {
	req, err := http.ReadRequest(br)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	defer req.Body.Close()

	if req.Method == http.MethodConnect {
		host, rawPort, splitErr := net.SplitHostPort(req.Host)
		if splitErr != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		portNum, portErr := strconv.ParseUint(rawPort, 10, 16)
		if portErr != nil || portNum == 0 {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		upstream, dialErr := dialPublicEgress(ctx, host, uint16(portNum), family)
		if dialErr != nil {
			status := "502 Bad Gateway"
			if errors.Is(dialErr, errProbePolicy) {
				status = "403 Forbidden"
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		defer context.AfterFunc(ctx, func() { _ = upstream.Close() })()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		copyTunnelBuffered(conn, br, upstream, budget)
		return
	}

	if !req.URL.IsAbs() || req.URL.Scheme != "http" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	port := uint16(80)
	if p := req.URL.Port(); p != "" {
		parsed, err := strconv.ParseUint(p, 10, 16)
		if err != nil || parsed == 0 {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		port = uint16(parsed)
	}
	upstream, dialErr := dialPublicEgress(ctx, req.URL.Hostname(), port, family)
	if dialErr != nil {
		status := "502 Bad Gateway"
		if errors.Is(dialErr, errProbePolicy) {
			status = "403 Forbidden"
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()
	defer context.AfterFunc(ctx, func() { _ = upstream.Close() })()
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.URL.Scheme = ""
	req.URL.Host = ""
	if err := writeHTTPProxyRequest(upstream, req, budget); err != nil {
		return
	}
	_, _ = copyWithBudget(conn, upstream, maxMediaUnlockTunnelBytes, budget)
}

func isAllowedEgressPort(port uint16) bool {
	return port == 80 || port == 443
}

func matchesEgressFamily(addr netip.Addr, family byte) bool {
	switch family {
	case 4:
		return addr.Is4()
	case 6:
		return addr.Is6()
	default:
		return true
	}
}

func dialPublicEgress(parent context.Context, host string, port uint16, family byte) (net.Conn, error) {
	if host == "" || !isAllowedEgressPort(port) || len(host) > 253 {
		return nil, errProbePolicy
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	local, err := localProbeIPs()
	if err != nil {
		return nil, errProbePolicy
	}
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addrs = []netip.Addr{literal.Unmap()}
	} else {
		network := "ip"
		if family == 4 {
			network = "ip4"
		} else if family == 6 {
			network = "ip6"
		}
		resolved, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
		if err != nil {
			return nil, err
		}
		addrs = resolved
	}
	if len(addrs) == 0 {
		return nil, errors.New("egress host did not resolve")
	}
	if len(addrs) > 64 {
		return nil, errProbePolicy
	}
	var allowed []netip.Addr
	for _, candidate := range addrs {
		addr := candidate.Unmap()
		if !PublicProbeIP(addr) || local[addr] {
			return nil, errProbePolicy
		}
		if matchesEgressFamily(addr, family) {
			allowed = append(allowed, addr)
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("no matching public address family")
	}
	dialNetwork := "tcp"
	if family == 4 {
		dialNetwork = "tcp4"
	} else if family == 6 {
		dialNetwork = "tcp6"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	for _, addr := range allowed {
		conn, err := dialer.DialContext(ctx, dialNetwork, net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("public egress connection failed")
}

type budgetedWriter struct {
	w         io.Writer
	budget    *sandboxEgressBudget
	remaining int64
}

func (bw *budgetedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > bw.remaining {
		return 0, errEgressBudgetExceeded
	}
	if bw.budget != nil && !bw.budget.consume(int64(len(p))) {
		return 0, errEgressBudgetExceeded
	}
	bw.remaining -= int64(len(p))
	return bw.w.Write(p)
}

func writeHTTPProxyRequest(upstream io.Writer, req *http.Request, budget *sandboxEgressBudget) error {
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.URL.Scheme = ""
	req.URL.Host = ""
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	return req.Write(&budgetedWriter{w: upstream, budget: budget, remaining: maxMediaUnlockTunnelBytes})
}

func copyWithBudget(dst io.Writer, src io.Reader, limit int64, budget *sandboxEgressBudget) (int64, error) {
	buf := make([]byte, 32*1024)
	var copied int64
	for copied < limit {
		toRead := len(buf)
		if rem := limit - copied; rem < int64(toRead) {
			toRead = int(rem)
		}
		nr, rerr := src.Read(buf[:toRead])
		if nr > 0 {
			if budget != nil && !budget.consume(int64(nr)) {
				return copied, errors.New("sandbox egress bandwidth budget exceeded")
			}
			nw, werr := dst.Write(buf[:nr])
			copied += int64(nw)
			if werr != nil {
				return copied, werr
			}
			if nw != nr {
				return copied, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return copied, nil
			}
			return copied, rerr
		}
	}
	return copied, nil
}

func copyTunnelBuffered(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, budget *sandboxEgressBudget) {
	copySandboxTunnelBuffered(client, clientReader, upstream, budget, sandboxExecTunnelBytes)
}

func copySandboxTunnelBuffered(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, budget *sandboxEgressBudget, limit int64) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := copyWithBudget(upstream, clientReader, limit, budget); err != nil {
			_ = upstream.Close()
			_ = client.Close()
			return
		}
		if half, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	if _, err := copyWithBudget(client, upstream, limit, budget); err != nil {
		_ = upstream.Close()
		_ = client.Close()
	} else if half, ok := client.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	<-done
}
