package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed ebpf/workloads_bpfel.o
var workloadsLittleEndian []byte

//go:embed ebpf/workloads_bpfeb.o
var workloadsBigEndian []byte

const cgroupRoot = "/sys/fs/cgroup"

type workloadsCollector struct {
	collection *ebpf.Collection
	links      []link.Link
	names      map[uint64]string
	refreshed  time.Time
}

func startWorkloads(index int, offset int64) (*workloadsCollector, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	_ = unix.Close(fd)
	if err != nil {
		return nil, err
	}
	object := workloadsLittleEndian
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		object = workloadsBigEndian
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	col, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	w := &workloadsCollector{collection: col}
	if err := col.Maps["workload_config"].Put(uint32(0), struct {
		Offset, NetNS uint64
		Index, Pad    uint32
	}{uint64(offset), cookie, uint32(index), 0}); err != nil {
		w.Close()
		return nil, err
	}
	for _, hook := range []struct {
		program string
		attach  ebpf.AttachType
	}{
		{"workload_in", ebpf.AttachCGroupInetIngress}, {"workload_out", ebpf.AttachCGroupInetEgress},
	} {
		// Do not fall back to legacy cgroup attachment, which can survive a
		// process crash. Older kernels can still report interface and TC data.
		path, err := os.Open(cgroupRoot)
		if err != nil {
			w.Close()
			return nil, err
		}
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(path.Fd()), Program: col.Programs[hook.program], Attach: hook.attach})
		path.Close()
		if err != nil {
			w.Close()
			return nil, err
		}
		w.links = append(w.links, l)
	}
	return w, nil
}

func (w *workloadsCollector) Close() {
	for _, l := range w.links {
		_ = l.Close()
	}
	w.collection.Close()
}

var unsafeWorkloadName = regexp.MustCompile(`[^a-zA-Z0-9_.@:-]`)

func (w *workloadsCollector) refreshNames(now time.Time) error {
	names := make(map[uint64]string)
	err := filepath.WalkDir(cgroupRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			return err
		}
		rel, _ := filepath.Rel(cgroupRoot, path)
		parts := strings.Split(rel, string(filepath.Separator))
		label := ""
		for _, part := range parts {
			if strings.HasSuffix(part, ".service") || strings.HasSuffix(part, ".scope") {
				label = part
			}
		}
		if label == "" {
			label = "cgroup-" + fmt.Sprint(st.Ino)
		}
		label = unsafeWorkloadName.ReplaceAllString(label, "_")
		if label[0] == '_' || strings.ContainsRune(".@:-", rune(label[0])) {
			label = "unit-" + label
		}
		names[st.Ino] = label[:min(len(label), 96)]
		return nil
	})
	if err == nil {
		w.names, w.refreshed = names, now
	}
	return err
}

func (w *workloadsCollector) read(stamp time.Time) (map[string]Traffic, string) {
	state := "healthy"
	if stamp.Sub(w.refreshed) >= time.Minute {
		if err := w.refreshNames(stamp); err != nil {
			state = "partial"
		}
	}
	current := uint64(stamp.UnixNano() / int64(captureSlice))
	type bucket struct{ Stamp, Group uint64 }
	var key bucket
	var counts Traffic
	var consumed []bucket
	result := make(map[string]Traffic)
	m := w.collection.Maps["workload_bytes"]
	iter := m.Iterate()
	for iter.Next(&key, &counts) {
		if key.Stamp > current {
			continue
		}
		consumed = append(consumed, key)
		if key.Stamp != current {
			continue
		}
		label := w.names[key.Group]
		if label == "" {
			label = fmt.Sprintf("cgroup-%d", key.Group)
		}
		result[label] = result[label].add(counts)
	}
	if iter.Err() != nil || len(consumed) >= int(m.MaxEntries()) {
		state = "partial"
	}
	for _, key := range consumed {
		if m.Delete(key) != nil {
			state = "partial"
		}
	}
	return addWorkloadCounts(nil, result), state
}

func addWorkloadCounts(dst, src map[string]Traffic) map[string]Traffic {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]Traffic, len(src))
	}
	for name, count := range src {
		dst[name] = dst[name].add(count)
	}
	if len(dst) <= 64 {
		return dst
	}
	type entry struct {
		name string
		size uint64
	}
	ranked := make([]entry, 0, len(dst))
	for name, count := range dst {
		if name != "other-workloads" {
			ranked = append(ranked, entry{name, count.RX + count.TX})
		}
	}
	slices.SortFunc(ranked, func(a, b entry) int {
		if a.size > b.size {
			return -1
		}
		if a.size < b.size {
			return 1
		}
		return strings.Compare(a.name, b.name)
	})
	for _, row := range ranked[63:] {
		dst["other-workloads"] = dst["other-workloads"].add(dst[row.name])
		delete(dst, row.name)
	}
	return dst
}
