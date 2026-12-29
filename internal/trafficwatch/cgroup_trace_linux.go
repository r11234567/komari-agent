//go:build linux

package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:embed ebpf/cgroup_mkdir_bpfel.o
var cgroupMkdirLE []byte

//go:embed ebpf/cgroup_mkdir_bpfeb.o
var cgroupMkdirBE []byte

type cgroupTracer struct {
	col      *ebpf.Collection
	tp       link.Link
	lookupFn func(id uint64, root string) (string, bool)
}

// validateCgroupMkdirFormat verifies the kernel tracepoint field layout before
// attaching so kernels with shifted offsets safely fall back to inotify.
func validateCgroupMkdirFormat(raw string) error {
	var hasRoot, hasID, hasPath bool
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "field:") {
			continue
		}
		switch {
		case strings.Contains(line, " root;") && strings.Contains(line, "offset:8;") && strings.Contains(line, "size:4;"):
			hasRoot = true
		case strings.Contains(line, " id;") && strings.Contains(line, "offset:16;") && strings.Contains(line, "size:8;"):
			hasID = true
		case strings.Contains(line, "__data_loc") && strings.Contains(line, "path;") && strings.Contains(line, "offset:24;") && strings.Contains(line, "size:4;"):
			hasPath = true
		}
	}
	if !hasRoot || !hasID || !hasPath {
		return errors.New("cgroup_mkdir tracepoint layout mismatch")
	}
	return nil
}

func readCgroupMkdirFormat() ([]byte, error) {
	var lastErr error
	for _, path := range []string{
		"/sys/kernel/tracing/events/cgroup/cgroup_mkdir/format",
		"/sys/kernel/debug/tracing/events/cgroup/cgroup_mkdir/format",
	} {
		raw, err := os.ReadFile(path)
		if err == nil {
			return raw, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func openCgroupTracer() (*cgroupTracer, error) {
	formatBytes, err := readCgroupMkdirFormat()
	if err != nil {
		return nil, err
	}
	if err := validateCgroupMkdirFormat(string(formatBytes)); err != nil {
		return nil, err
	}
	raw := cgroupMkdirLE
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		raw = cgroupMkdirBE
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	col, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	prog := col.Programs["trace_cgroup_mkdir"]
	if prog == nil {
		col.Close()
		return nil, fmt.Errorf("missing trace_cgroup_mkdir program")
	}
	tp, err := link.Tracepoint("cgroup", "cgroup_mkdir", prog, nil)
	if err != nil {
		col.Close()
		return nil, err
	}
	return &cgroupTracer{col: col, tp: tp}, nil
}

func (ct *cgroupTracer) lookup(id uint64, root string) (string, bool) {
	if ct == nil || id == 0 {
		return "", false
	}
	if ct.lookupFn != nil {
		return ct.lookupFn(id, root)
	}
	if ct.col == nil {
		return "", false
	}
	m := ct.col.Maps["cgroup_paths"]
	if m == nil {
		return "", false
	}
	var val [256]byte
	if err := m.Lookup(id, &val); err != nil {
		return "", false
	}
	end := bytes.IndexByte(val[:], 0)
	var rel string
	if end >= 0 {
		rel = string(val[:end])
	} else {
		rel = string(val[:])
	}
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", false
	}
	if root == "" {
		root = cgroupRoot
	}
	fullPath := root
	if trimmed := strings.TrimPrefix(rel, "/"); trimmed != "" {
		fullPath = filepath.Join(root, filepath.FromSlash(trimmed))
	}
	return workloadLabel(root, fullPath, id), true
}

func (ct *cgroupTracer) Close() {
	if ct == nil {
		return
	}
	if ct.tp != nil {
		_ = ct.tp.Close()
	}
	if ct.col != nil {
		ct.col.Close()
	}
}
