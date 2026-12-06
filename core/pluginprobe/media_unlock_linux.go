package pluginprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const mediaUnlockExecutable = "media-unlock-test"
const mediaUnlockArtifactLimit = 24 << 20
const mediaUnlockOutputLimit = 96 << 10
const MediaUnlockRelease = "v1.9.10-1788951725"

// MediaUnlockTest release v1.9.10-1788951725. Only architectures with a
// corresponding seccomp policy use this task.
var mediaUnlockArtifacts = map[string]string{
	"386":     "416ca063810f7d106362b70a329aa077ecd65173803d9acaaca3cb0b83cff8f1",
	"amd64":   "10926e3499781f5648486bd30aab04dd679db6d1a81c9f4eaf064da15aeb43b6",
	"arm5":    "c0bcb9154df006b55bf22a8bef1e00808d1a06829cf928ceb6ab1dab77fe9758",
	"arm6":    "1fb2020f9c3ddc2c09efa55230d56e55733cbaafcb9c6f2f04e7f474b599a85b",
	"arm7":    "0c408f7d875f881ebc18db96312422fbf88df1d9095f5122b6aa00a73aec0a3a",
	"arm64":   "16bd9d56b448ff690918ab485eb812a40d09e701a7407a8eb3146deac5433ca3",
	"loong64": "2e8066f72487b843497629b839f8d03b6c76f41b58a451ae8839c5d89c4cbec9",
}

var mediaUnlockDNSName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)

type mediaUnlockPolicy struct {
	Hosts []string `json:"hosts"`
}

func mediaUnlockPolicyPath(m *hostops.Manifest) string {
	return filepath.Join(filepath.Dir(m.HostPolicyFile), m.ServiceName+".media-unlock.json")
}

func loadMediaUnlockPolicy(m *hostops.Manifest) (map[string]struct{}, error) {
	var policy mediaUnlockPolicy
	if err := hostops.ReadJSON(mediaUnlockPolicyPath(m), &policy, true); err != nil || len(policy.Hosts) == 0 || len(policy.Hosts) > 512 {
		return nil, &taskDiagnosticError{
			diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_POLICY,
			cause:      errors.New("local media unlock destination policy is unavailable"),
		}
	}
	hosts := make(map[string]struct{}, len(policy.Hosts))
	for _, host := range policy.Hosts {
		if len(host) > 253 || !mediaUnlockDNSName.MatchString(host) {
			return nil, &taskDiagnosticError{
				diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_POLICY,
				cause:      errors.New("media unlock destinations must be exact lowercase DNS names"),
			}
		}
		hosts[host] = struct{}{}
	}
	return hosts, nil
}

func openMediaUnlockArtifact(m *hostops.Manifest, approvedDigest func(string) bool) (*os.File, error) {
	path := filepath.Join(filepath.Dir(m.HostTool), mediaUnlockExecutable)
	if hostops.TrustedPath(path) != nil {
		return nil, &taskDiagnosticError{
			diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_ARTIFACT,
			cause:      errors.New("trusted MediaUnlockTest release is unavailable"),
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &taskDiagnosticError{
			diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_ARTIFACT,
			cause:      err,
		}
	}
	f := os.NewFile(uintptr(fd), path)
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err == nil && stat.Uid == 0 && stat.Mode&unix.S_IFMT == unix.S_IFREG &&
		stat.Mode&07777 == 0755 && stat.Size > 0 && stat.Size <= mediaUnlockArtifactLimit {
		hash := sha256.New()
		if size, err := io.Copy(hash, io.LimitReader(f, mediaUnlockArtifactLimit+1)); err == nil &&
			size == stat.Size && approvedDigest(hex.EncodeToString(hash.Sum(nil))) {
			if _, err := f.Seek(0, io.SeekStart); err == nil {
				return f, nil
			}
		}
	}
	f.Close()
	return nil, &taskDiagnosticError{
		diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_ARTIFACT,
		cause:      errors.New("MediaUnlockTest executable does not match the approved build"),
	}
}

func approvedMediaUnlockDigest(arch, digest string) bool {
	if arch == "arm" {
		return digest == mediaUnlockArtifacts["arm5"] || digest == mediaUnlockArtifacts["arm6"] || digest == mediaUnlockArtifacts["arm7"]
	}
	return digest != "" && digest == mediaUnlockArtifacts[arch]
}

func mediaUnlockCA() (*os.File, error) {
	for _, path := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil && hostops.TrustedPath(resolved) == nil {
			return os.Open(resolved)
		}
	}
	return nil, &taskDiagnosticError{
		diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_CA_BUNDLE,
		cause:      errors.New("no trusted certificate bundle for the media unlock probe"),
	}
}

type mediaUnlockInput struct {
	Check  bool     `json:"check"`
	Family uint32   `json:"family"`
	Groups []uint32 `json:"groups"`
	Nonce  string   `json:"nonce"`
}

func checkMediaUnlock(parent context.Context, m *hostops.Manifest) error {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	_, err := mediaUnlockSandbox(ctx, m, mediaUnlockInput{Check: true, Family: 4})
	return err
}

func runMediaUnlock(ctx context.Context, m *hostops.Manifest, lease *pluginjobv1.PluginLease) (proto.Message, error) {
	task, _ := pluginjob.ByGrant(lease.GetGrant())
	value, valid := task.Parameters(lease)
	params, _ := value.(*pluginjobv1.MediaUnlockProbeRequest)
	if !valid || params == nil {
		return nil, errors.New("invalid media unlock parameters")
	}
	result := &pluginjobv1.MediaUnlockProbeResult{ObservedAt: timestamppb.Now()}
	families := []uint32{params.IpMode}
	if params.IpMode == 0 {
		families = []uint32{4, 6}
	}
	type familyResult struct {
		services []*pluginjobv1.MediaUnlockServiceResult
		err      error
	}
	all := make([]familyResult, len(families))
	var wg sync.WaitGroup
	for i, family := range families {
		wg.Go(func() {
			output, err := mediaUnlockSandbox(ctx, m, mediaUnlockInput{Family: family, Groups: params.Groups})
			if err == nil {
				all[i].services, err = parseMediaUnlockOutput(output, family, params.Groups)
			}
			all[i].err = err
		})
	}
	wg.Wait()
	for _, family := range all {
		result.Services = append(result.Services, family.services...)
	}
	if len(result.Services) == 0 {
		errs := []error{errors.New("media unlock probe reported no service results")}
		for _, family := range all {
			errs = append(errs, family.err)
		}
		return nil, errors.Join(errs...)
	}
	return result, nil
}

func mediaUnlockSandbox(ctx context.Context, m *hostops.Manifest, input mediaUnlockInput) ([]byte, error) {
	hosts, err := loadMediaUnlockPolicy(m)
	if err != nil {
		return nil, err
	}
	artifact, err := openMediaUnlockArtifact(m, func(digest string) bool {
		return approvedMediaUnlockDigest(runtime.GOARCH, digest)
	})
	if err != nil {
		return nil, err
	}
	defer artifact.Close()
	ca, err := mediaUnlockCA()
	if err != nil {
		return nil, err
	}
	defer ca.Close()
	broker, err := startMediaUnlockBroker(ctx, hosts, input.Family, input.Check)
	if err != nil {
		return nil, err
	}
	defer broker.Close()
	input.Nonce = broker.nonce
	encoded, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	mounts := []string{"--ro-bind-fd", "4", "/unlock", "--ro-bind-fd", "5", "/ca.pem", "--ro-bind-fd", "6", "/egress.sock",
		"--dev-bind", "/dev/null", "/dev/null",
		"--size", "1048576", "--tmpfs", "/tmp", "--setenv", "HOME", "/tmp", "--setenv", "SSL_CERT_FILE", "/ca.pem", "--setenv", "LC_ALL", "C"}
	output, err := runSandboxWithFiles(ctx, m, MediaUnlockProbeCommand, mounts, bytes.NewReader(encoded), mediaUnlockOutputLimit,
		[]*os.File{artifact, ca, broker.socket})
	if blocked := broker.denials.snapshot(); len(blocked) != 0 {
		log.Printf("Plugin media unlock on %s (IPv%d) blocked by local destination policy: %s",
			m.ServiceName, input.Family, strings.Join(blocked, ", "))
	}
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "--ro-bind-fd") || strings.Contains(msg, "unknown option") {
			return nil, &taskDiagnosticError{
				diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_BWRAP_UNSUPPORTED,
				cause:      err,
			}
		}
		return nil, err
	}
	if input.Check && output.buffer.String() != "media-unlock-ready\n" {
		return nil, errors.New("media unlock sandbox self-check failed")
	}
	return output.buffer.Bytes(), nil
}

func probeMediaUnlock(out io.Writer) error {
	var input mediaUnlockInput
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 2048))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || (input.Family != 4 && input.Family != 6) || len(input.Groups) > 12 || len(input.Nonce) < 26 || len(input.Nonce) > 128 {
		return errors.New("invalid media unlock sandbox input")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	if input.Check {
		conn, err := net.DialTimeout("unix", "/egress.sock", time.Second)
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(conn, input.Nonce); err != nil {
			_ = conn.Close()
			return err
		}
		var value [1]byte
		_, checkErr := io.ReadFull(conn, value[:])
		_ = conn.Close()
		if checkErr != nil || value[0] != 1 {
			return errors.New("media unlock sandbox cannot reach its private broker")
		}
		cmd := exec.Command("/unlock", "-v")
		version, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("media unlock sandbox could not start the pinned executable: %w", err)
		}
		if strings.TrimSpace(string(version)) != "1.9.10" {
			return errors.New("media unlock sandbox reported an unexpected executable version")
		}
		_, err = io.WriteString(out, "media-unlock-ready\n")
		return err
	}
	groups := make([]string, 0, len(input.Groups))
	for _, group := range input.Groups {
		if group > 11 {
			return errors.New("invalid media unlock group")
		}
		groups = append(groups, strconv.FormatUint(uint64(group), 10))
	}
	if len(groups) == 0 {
		return errors.New("no media unlock groups selected")
	}
	go forwardMediaUnlockConnections(listener, input.Nonce)
	cmd := exec.Command("/unlock", "-socks-proxy", "socks5://"+listener.Addr().String(),
		"-m", strconv.FormatUint(uint64(input.Family), 10), "-region", strings.Join(groups, ","), "-conc", "12", "-show-active=false")
	cmd.Stdout = out
	return cmd.Run()
}
