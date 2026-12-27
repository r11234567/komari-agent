package pluginprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const maxIPQALogBytes = 512 << 10
const maxIPQASandboxInput = 768 << 10
const ipqaAlertTimestamp = "2006-01-02 15:04:05"

type ipqaSandboxInput struct {
	Request    []byte
	LogPresent bool
	Log        []byte
	Entries    []*pluginjobv1.IpqaArchiveEntry
}

func ipqaArchiveDir(m *hostops.Manifest) string {
	return filepath.Join(hostops.Registry, m.ServiceName+".ipqa-export")
}

func checkIPQAArchive(_ context.Context, m *hostops.Manifest) error {
	root, err := openIPQAArchiveDir(ipqaArchiveDir(m))
	if err != nil {
		return err
	}
	return root.Close()
}

func openIPQAArchiveDir(path string) (*os.Root, error) {
	if err := hostops.TrustedPath(path); err != nil {
		return nil, &taskDiagnosticError{
			diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_EXPORT,
			cause:      errors.New("trusted IPQA export directory is unavailable"),
		}
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, &taskDiagnosticError{
			diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_EXPORT,
			cause:      errors.New("IPQA export directory must be root-owned and mode 0700"),
		}
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, &taskDiagnosticError{
			diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_EXPORT,
			cause:      err,
		}
	}
	return root, nil
}

func runIPQAArchive(ctx context.Context, m *hostops.Manifest, lease *pluginjobv1.PluginLease) (proto.Message, error) {
	task, _ := pluginjob.ByGrant(lease.GetGrant())
	value, valid := task.Parameters(lease)
	if !valid {
		return nil, errors.New("invalid IPQA archive request")
	}
	request := value.(*pluginjobv1.IpqaArchiveRequest)
	root, err := openIPQAArchiveDir(ipqaArchiveDir(m))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	input, err := prepareIPQAArchive(root, request)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(input)
	if err != nil || len(encoded) > maxIPQASandboxInput {
		return nil, errors.New("IPQA export exceeds sandbox input limits")
	}
	mounts := ipqaTimezoneArgs(os.Getenv("TZ"))
	output, err := runSandbox(ctx, m, IPQAArchiveProbeCommand, mounts, bytes.NewReader(encoded), pluginjob.MaxResultBytes)
	if err != nil {
		return nil, err
	}
	result := &pluginjobv1.IpqaArchiveResult{}
	if err := (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(output.buffer.Bytes(), result); err != nil {
		return nil, errors.New("invalid IPQA sandbox result")
	}
	report := &pluginjobv1.ReportPluginJobRequest{}
	if !task.SetWireResult(report, result, true) || !task.ResultMatches(lease, result) {
		return nil, errors.New("unexpected IPQA sandbox result")
	}
	return result, nil
}

var ipqaTimezoneName = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)

func ipqaTimezoneArgs(tz string) []string {
	args := []string{"--ro-bind-try", "/etc/localtime", "/etc/localtime"}
	if tz == "UTC" {
		return append(args, "--setenv", "TZ", tz)
	}
	if len(tz) > 128 || !ipqaTimezoneName.MatchString(tz) {
		return args
	}
	zone := filepath.Join("/usr/share/zoneinfo", tz)
	if info, err := os.Stat(zone); err != nil || !info.Mode().IsRegular() {
		return args
	}
	return append(args, "--ro-bind", zone, zone, "--setenv", "TZ", tz)
}

func prepareIPQAArchive(root *os.Root, request *pluginjobv1.IpqaArchiveRequest) (ipqaSandboxInput, error) {
	encoded, err := proto.Marshal(request)
	input := ipqaSandboxInput{Request: encoded}
	if err != nil {
		return input, err
	}
	switch op := request.Operation.(type) {
	case *pluginjobv1.IpqaArchiveRequest_Alerts:
		file, _, err := openIPQAExportFile(root, "alerts.log", maxIPQALogBytes)
		if errors.Is(err, os.ErrNotExist) {
			return input, nil
		}
		if err != nil {
			return input, err
		}
		defer file.Close()
		input.LogPresent = true
		input.Log, err = readIPQAExportFile(file, maxIPQALogBytes)
		return input, err
	case *pluginjobv1.IpqaArchiveRequest_List:
		for _, family := range []uint32{4, 6} {
			entries, err := listIPQAExport(root, family, pluginjob.MaxIPQAArchiveFiles-len(input.Entries))
			if err != nil {
				return input, err
			}
			input.Entries = append(input.Entries, entries...)
		}
	case *pluginjobv1.IpqaArchiveRequest_Read:
		budget := pluginjob.MaxIPQAArchiveData
		for _, key := range op.Read.Files {
			entry, err := loadIPQAEntry(root, key, min(budget, pluginjob.MaxSnapshotBytes), true)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return input, err
			}
			input.Entries = append(input.Entries, entry)
			budget -= len(entry.Json)
		}
	default:
		return input, errors.New("unsupported IPQA export operation")
	}
	return input, nil
}

const maxIPQAExportDirEntries = pluginjob.MaxIPQAArchiveFiles*2 + 64

func listIPQAExport(root *os.Root, family uint32, limit int) ([]*pluginjobv1.IpqaArchiveEntry, error) {
	dir := fmt.Sprintf("v%d", family)
	if err := hostops.TrustedPath(filepath.Join(root.Name(), dir)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	file, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	names, err := file.Readdirnames(maxIPQAExportDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxIPQAExportDirEntries {
		return nil, errors.New("IPQA export directory contains too many entries")
	}
	entries := make([]*pluginjobv1.IpqaArchiveEntry, 0, min(len(names), limit))
	for _, name := range names {
		key := &pluginjobv1.IpqaArchiveKey{IpFamily: family, Name: name}
		if !pluginjob.ValidIPQAArchiveKey(key) {
			continue
		}
		if len(entries) >= limit {
			return nil, errors.New("IPQA export contains too many archives")
		}
		entry, err := loadIPQAEntry(root, key, pluginjob.MaxSnapshotBytes, false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func loadIPQAEntry(root *os.Root, key *pluginjobv1.IpqaArchiveKey, limit int, read bool) (*pluginjobv1.IpqaArchiveEntry, error) {
	if !pluginjob.ValidIPQAArchiveKey(key) {
		return nil, errors.New("invalid IPQA archive key")
	}
	file, info, err := openIPQAExportFile(root, filepath.Join(fmt.Sprintf("v%d", key.IpFamily), key.Name), limit)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entry := &pluginjobv1.IpqaArchiveEntry{Key: key, Size: uint32(info.Size()), ModifiedEpoch: info.ModTime().Unix()}
	if read {
		data, err := readIPQAExportFile(file, limit)
		if err != nil || len(data) != int(entry.Size) {
			return nil, errors.New("IPQA archive changed while reading")
		}
		entry.Json = string(data)
	}
	return entry, nil
}

func openIPQAExportFile(root *os.Root, name string, limit int) (*os.File, os.FileInfo, error) {
	if err := hostops.TrustedPath(filepath.Join(root.Name(), name)); err != nil {
		return nil, nil, err
	}
	file, err := root.OpenFile(name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	var stat unix.Stat_t
	if err != nil || unix.Fstat(int(file.Fd()), &stat) != nil || stat.Uid != 0 ||
		!info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > int64(limit) {
		_ = file.Close()
		return nil, nil, errors.New("IPQA export file must be a bounded root-owned 0600 regular file")
	}
	return file, info, nil
}

func readIPQAExportFile(file *os.File, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("IPQA export exceeds the file size limit")
	}
	return data, nil
}

func probeIPQAArchive(out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxIPQASandboxInput+1))
	if err != nil || len(raw) > maxIPQASandboxInput {
		return errors.New("IPQA sandbox input exceeds its limit")
	}
	var input ipqaSandboxInput
	if err := json.Unmarshal(raw, &input); err != nil || len(input.Request) > pluginjob.MaxParameterBytes {
		return errors.New("invalid IPQA sandbox input")
	}
	task, _ := pluginjob.ByKey(pluginjob.TaskKey{Name: "ipqa.readArchive", Version: 1})
	lease := &pluginjobv1.PluginLease{TaskParameters: input.Request, Grant: &pluginjobv1.PluginGrant{TaskRef: task.Key().Ref()}}
	params, ok := task.Parameters(lease)
	if !ok {
		return errors.New("invalid IPQA sandbox request")
	}
	result := &pluginjobv1.IpqaArchiveResult{ObservedAt: timestamppb.Now()}
	entries := &pluginjobv1.IpqaArchiveEntries{Entries: input.Entries}
	switch op := params.(*pluginjobv1.IpqaArchiveRequest).Operation.(type) {
	case *pluginjobv1.IpqaArchiveRequest_Alerts:
		alerts, err := filterIPQAAlerts(input.Log, input.LogPresent, op.Alerts, time.Local)
		if err != nil {
			return err
		}
		result.Operation = &pluginjobv1.IpqaArchiveResult_Alerts{Alerts: alerts}
	case *pluginjobv1.IpqaArchiveRequest_List:
		result.Operation = &pluginjobv1.IpqaArchiveResult_List{List: entries}
	case *pluginjobv1.IpqaArchiveRequest_Read:
		result.Operation = &pluginjobv1.IpqaArchiveResult_Read{Read: entries}
	}
	report := &pluginjobv1.ReportPluginJobRequest{}
	if !task.SetWireResult(report, result, true) || !task.ResultMatches(lease, result) {
		return errors.New("IPQA sandbox result violates the task contract")
	}
	_, err = out.Write(report.TaskResult)
	return err
}

func filterIPQAAlerts(data []byte, present bool, window *pluginjobv1.IpqaAlertWindow, location *time.Location) (*pluginjobv1.IpqaAlertResults, error) {
	result := &pluginjobv1.IpqaAlertResults{LogPresent: present}
	remaining := pluginjob.MaxIPQAArchiveData
	for raw := range bytes.SplitSeq(data, []byte("\n")) {
		line := string(bytes.TrimSuffix(raw, []byte("\r")))
		if !validIPQAAlertText(line) {
			continue
		}
		date, _, _ := strings.Cut(line, "|")
		at, err := time.ParseInLocation(ipqaAlertTimestamp, date, location)
		if err != nil || at.Unix() < window.StartEpoch || at.Unix() > window.EndEpoch {
			continue
		}
		if len(line) > remaining || len(result.Alerts) == pluginjob.MaxIPQAArchiveFiles {
			return nil, errors.New("IPQA alert result exceeds its limit")
		}
		remaining -= len(line)
		result.Alerts = append(result.Alerts, &pluginjobv1.IpqaAlertLine{Epoch: at.Unix(), Line: line})
	}
	return result, nil
}

func validIPQAAlertText(line string) bool {
	return len(line) <= pluginjob.MaxIPQAAlertLine && utf8.ValidString(line) &&
		!strings.ContainsAny(line, "\r\n\x00") && strings.Count(line, "|") >= 2
}
