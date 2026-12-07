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
	"strconv"
	"strings"
	"sync"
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
	SandboxExecChildFlag = "--sandbox-exec-child"

	defaultSandboxExecTimeout = 30 * time.Second
	maxSandboxExecWireBytes   = 512 << 10
	sandboxExecTmpfsLimit     = "33554432" // 32 MiB
	sandboxExecRlimitFsize    = 16 << 20   // 16 MiB
	sandboxExecRlimitAS       = 512 << 20  // 512 MiB
	sandboxExecRlimitNofile   = 256
	sandboxExecRlimitNproc    = 64
)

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

func sandboxExecMounts() []string {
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
	args = append(args,
		"--size", sandboxExecTmpfsLimit, "--tmpfs", "/tmp",
		"--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv", "HOME", "/tmp",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "LC_ALL", "C",
		"--setenv", "LANG", "C",
	)
	return args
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
	args = append(args, sandboxExecMounts()...)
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
		mounts = append(mounts, "--ro-bind", filepath.Clean(dir), "/exports/"+name)
	}
	return mounts, nil
}

func RunSandboxExec(parent context.Context, m *hostops.Manifest, req *pluginjobv1.SandboxExecRequest, allowNetwork bool, exports map[string]string) (*pluginjobv1.SandboxExecResult, error) {
	if req == nil || strings.TrimSpace(req.Command) == "" {
		return nil, errors.New("sandbox command is required")
	}
	if !allowNetwork && len(req.ExportNames) > 0 {
		return nil, errors.New("offline sandbox does not permit host exports")
	}
	timeout := defaultSandboxExecTimeout
	if req.TimeoutSeconds > 0 {
		secs := min(req.TimeoutSeconds, uint32(pluginjob.MaxExecTimeoutSeconds))
		timeout = time.Duration(secs) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout+2*time.Second)
	defer cancel()

	if allowNetwork {
		if m == nil || os.Geteuid() != 0 {
			return nil, errors.New("networked sandbox execution requires a root-managed Agent")
		}
		exportMounts, err := sandboxExportMounts(req.ExportNames, exports)
		if err != nil {
			return nil, err
		}
		return runSandboxExecNetwork(ctx, m, req.Command, uint32(timeout.Seconds()), timeout, exportMounts)
	}
	if os.Geteuid() == 0 && m != nil && hostops.TrustedPath(m.HostTool) == nil {
		return runSandboxExecHostTool(ctx, m, req.Command, uint32(timeout.Seconds()))
	}
	return runSandboxExecUnprivileged(ctx, parent, req.Command, timeout)
}

func runSandboxExecHostTool(ctx context.Context, m *hostops.Manifest, command string, timeoutSeconds uint32) (*pluginjobv1.SandboxExecResult, error) {
	encoded, err := json.Marshal(sandboxExecInput{Command: command, TimeoutSeconds: timeoutSeconds})
	if err != nil {
		return nil, err
	}
	output, err := runSandboxWithFiles(ctx, m, SandboxExecCommand, sandboxExecMounts(), bytes.NewReader(encoded), maxSandboxExecWireBytes, nil)
	if err != nil {
		return nil, err
	}
	return decodeSandboxExecOutput(output.buffer.Bytes())
}

func runSandboxExecNetwork(ctx context.Context, m *hostops.Manifest, command string, timeoutSeconds uint32, timeout time.Duration, exportMounts []string) (*pluginjobv1.SandboxExecResult, error) {
	ca, err := mediaUnlockCA()
	if err != nil {
		return nil, err
	}
	defer ca.Close()
	broker, err := startSandboxEgressBroker(ctx, timeout)
	if err != nil {
		return nil, err
	}
	defer broker.Close()
	encoded, err := json.Marshal(sandboxExecInput{Command: command, TimeoutSeconds: timeoutSeconds, Nonce: broker.nonce})
	if err != nil {
		return nil, err
	}
	mounts := sandboxExecMounts()
	mounts = append(mounts, exportMounts...)
	mounts = append(mounts,
		"--ro-bind-fd", "4", "/ca.pem",
		"--ro-bind-fd", "5", "/egress.sock",
		"--setenv", "SSL_CERT_FILE", "/ca.pem",
		"--setenv", "CURL_CA_BUNDLE", "/ca.pem",
		"--setenv", "REQUESTS_CA_BUNDLE", "/ca.pem",
		"--setenv", "NODE_EXTRA_CA_CERTS", "/ca.pem",
	)
	output, err := runSandboxWithFiles(ctx, m, SandboxExecNetCommand, mounts, bytes.NewReader(encoded), maxSandboxExecWireBytes, []*os.File{ca, broker.socket})
	if err != nil {
		return nil, err
	}
	return decodeSandboxExecOutput(output.buffer.Bytes())
}

func runSandboxExecUnprivileged(outerCtx, parent context.Context, command string, timeout time.Duration) (*pluginjobv1.SandboxExecResult, error) {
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

	args := []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts",
		"--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL", "--seccomp", "3",
		"--chdir", "/",
		"--ro-bind", exePath, "/probe",
	}
	args = append(args, sandboxExecMounts()...)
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

// ExecSandboxChild enforces kernel resource limits via setrlimit and immediately
// replaces the process image with /bin/sh -c <command> via SYS_EXECVE.
func ExecSandboxChild(command string) error {
	if strings.TrimSpace(command) == "" || len(command) > pluginjob.MaxExecCommandBytes || strings.ContainsRune(command, '\x00') {
		return errors.New("invalid sandbox command")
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
	envPtrs, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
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
	if err := setClampedRlimit(unix.RLIMIT_NPROC, sandboxExecRlimitNproc); err != nil {
		return fmt.Errorf("set RLIMIT_NPROC: %w", err)
	}
	var asCur unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_AS, &asCur); err != nil {
		return fmt.Errorf("get RLIMIT_AS: %w", err)
	}
	asLimit := uint64(sandboxExecRlimitAS)
	if asCur.Max != unix.RLIM_INFINITY && asCur.Max < asLimit {
		asLimit = asCur.Max
	}
	nextAS := unix.Rlimit{Cur: asLimit, Max: asLimit}
	if err := unix.Setrlimit(unix.RLIMIT_AS, &nextAS); err != nil {
		return fmt.Errorf("set RLIMIT_AS: %w", err)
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

	var proxyEnv []string
	if allowNetwork {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer listener.Close()
		go forwardMediaUnlockConnections(listener, input.Nonce)
		httpProxy := "http://" + listener.Addr().String()
		socksProxy := "socks5h://" + listener.Addr().String()
		proxyEnv = []string{
			"HTTP_PROXY=" + httpProxy,
			"http_proxy=" + httpProxy,
			"HTTPS_PROXY=" + httpProxy,
			"https_proxy=" + httpProxy,
			"ALL_PROXY=" + socksProxy,
			"all_proxy=" + socksProxy,
		}
	}

	cmd := exec.CommandContext(ctx, "/probe", SandboxExecChildFlag, input.Command)
	cmd.Dir = "/tmp"
	cmd.Env = append([]string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"LC_ALL=C",
		"LANG=C",
		"SSL_CERT_FILE=/ca.pem",
		"CURL_CA_BUNDLE=/ca.pem",
		"REQUESTS_CA_BUNDLE=/ca.pem",
		"NODE_EXTRA_CA_CERTS=/ca.pem",
	}, proxyEnv...)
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

type sandboxEgressBroker struct {
	socket *os.File
	nonce  string
	stop   context.CancelFunc
	close  func()
}

func (b *sandboxEgressBroker) Close() {
	b.stop()
	b.socket.Close()
	b.close()
}

func startSandboxEgressBroker(parent context.Context, timeout time.Duration) (*sandboxEgressBroker, error) {
	if timeout <= 0 {
		timeout = defaultSandboxExecTimeout
	}
	connDeadline := timeout + 5*time.Second
	dir, err := os.MkdirTemp("/run", "komari-egress-")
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
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		cleanup()
		return nil, err
	}
	ctx, stop := context.WithCancel(parent)
	nonce := rand.Text()
	broker := &sandboxEgressBroker{socket: os.NewFile(uintptr(fd), path), nonce: nonce, stop: stop, close: cleanup}
	go func() {
		slots := make(chan struct{}, maxMediaUnlockTunnels)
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
					key := make([]byte, len(nonce))
					if _, err := io.ReadFull(conn, key); err != nil || subtle.ConstantTimeCompare(key, []byte(nonce)) != 1 {
						return
					}
					serveSandboxEgressConn(ctx, conn, connDeadline)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return broker, nil
}

func serveSandboxEgressConn(ctx context.Context, conn net.Conn, connDeadline time.Duration) {
	_ = conn.SetDeadline(time.Now().Add(connDeadline))
	br := bufio.NewReaderSize(conn, 8192)
	peek, err := br.Peek(1)
	if err != nil {
		return
	}
	if peek[0] == 5 {
		serveSandboxSOCKS5(ctx, conn, br)
		return
	}
	serveSandboxHTTPProxy(ctx, conn, br)
}

func serveSandboxSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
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
	upstream, err := dialPublicEgress(ctx, host, port)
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
	copyTunnelBuffered(conn, br, upstream)
}

func serveSandboxHTTPProxy(ctx context.Context, conn net.Conn, br *bufio.Reader) {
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
		upstream, dialErr := dialPublicEgress(ctx, host, uint16(portNum))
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
		copyTunnelBuffered(conn, br, upstream)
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
	upstream, dialErr := dialPublicEgress(ctx, req.URL.Hostname(), port)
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
	if err := req.Write(upstream); err != nil {
		return
	}
	_, _ = io.CopyN(conn, upstream, maxMediaUnlockTunnelBytes)
}

func dialPublicEgress(parent context.Context, host string, port uint16) (net.Conn, error) {
	if host == "" || port == 0 || len(host) > 253 {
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
		resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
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
		allowed = append(allowed, addr)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	for _, addr := range allowed {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("public egress connection failed")
}

func copyTunnelBuffered(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.CopyN(upstream, clientReader, maxMediaUnlockTunnelBytes)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	_, _ = io.CopyN(client, upstream, maxMediaUnlockTunnelBytes)
	if half, ok := client.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	<-done
}
