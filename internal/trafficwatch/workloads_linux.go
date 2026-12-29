package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/netip"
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
	collection          *ebpf.Collection
	links               []link.Link
	root                string
	cgroupTrace         *cgroupTracer
	watcher             *cgroupWatcher
	names               map[uint64]string
	seen                map[uint64]time.Time
	programs            *programCollector
	tcpEdges, unixEdges *programCollector
	paths               *containerPaths
	containerTopology   bool
	refreshed           time.Time
	config              workloadConfig
	compat              bool
}

type workloadConfig struct {
	Offset, NetNS     uint64
	Index, Generation uint32
}

type workloadAddress struct {
	IP         [16]byte
	Generation uint32
}

func startWorkloads(index int, offset int64, addresses []netip.Addr) (*workloadsCollector, error) {
	return openWorkloads(index, offset, addresses, false)
}

func openWorkloads(index int, offset int64, addresses []netip.Addr, compat bool) (*workloadsCollector, error) {
	var cookie uint64
	if !compat {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("open socket for network namespace cookie: %w", err)
		}
		cookie, err = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		_ = unix.Close(fd)
		compat = errors.Is(err, unix.ENOPROTOOPT)
		if err != nil && !compat {
			return nil, fmt.Errorf("read socket network namespace cookie: %w", err)
		}
	}
	object := workloadsLittleEndian
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		object = workloadsBigEndian
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	col, err := loadWorkloadPrograms(spec, compat)
	if err != nil && !compat && lacksWorkloadCookie(err) {
		compat = true
		col, err = loadWorkloadPrograms(spec, true)
	}
	if err != nil {
		return nil, &collectorFailure{"workloads_load_failed", err}
	}
	w := &workloadsCollector{
		collection: col,
		compat:     compat,
		root:       cgroupRoot,
		names:      make(map[uint64]string),
		seen:       make(map[uint64]time.Time),
		config:     workloadConfig{Offset: uint64(offset), NetNS: cookie, Index: uint32(index)},
	}
	if err := w.setAddresses(addresses); err != nil {
		w.Close()
		return nil, err
	}
	w.cgroupTrace, err = openCgroupTracer()
	if err != nil {
		log.Printf("Optional eBPF cgroup_mkdir tracer unavailable: %v", err)
	}
	w.watcher, err = startCgroupWatcher(w.root)
	if err != nil {
		log.Printf("Optional cgroup lifecycle watcher unavailable: %v", err)
	}
	prefix := "workload_"
	if compat {
		prefix += "compat_"
	}
	for _, hook := range []struct {
		program string
		attach  ebpf.AttachType
	}{
		{prefix + "in", ebpf.AttachCGroupInetIngress}, {prefix + "out", ebpf.AttachCGroupInetEgress},
	} {
		// Do not fall back to legacy cgroup attachment, which can survive a
		// process crash. Older kernels can still report interface and TC data.
		path, err := os.Open(cgroupRoot)
		if err != nil {
			w.Close()
			return nil, fmt.Errorf("open cgroup root: %w", err)
		}
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(path.Fd()), Program: col.Programs[hook.program], Attach: hook.attach})
		path.Close()
		if err != nil {
			w.Close()
			return nil, &collectorFailure{"workloads_attach_failed", fmt.Errorf("%s: %w", hook.program, err)}
		}
		w.links = append(w.links, l)
	}
	w.programs, err = openPrograms(w)
	if err != nil {
		log.Printf("Optional socket creator accounting unavailable: %v", err)
	}
	w.tcpEdges, err = openExchange("tcp", w.config.Offset)
	if err != nil {
		log.Printf("Local TCP exchange accounting unavailable: %v", err)
	}
	w.unixEdges, err = openExchange("unix", w.config.Offset)
	if err != nil {
		log.Printf("Local Unix exchange accounting unavailable: %v", err)
	}
	w.paths, err = openContainerPaths(w)
	if err != nil {
		log.Printf("Optional container path accounting unavailable: %v", err)
	} else {
		if err = w.refreshNames(time.Now(), nil); err != nil {
			log.Printf("Container topology discovery: %v", err)
		}
	}
	return w, nil
}

func loadWorkloadPrograms(spec *ebpf.CollectionSpec, compat bool) (*ebpf.Collection, error) {
	selected := spec.Copy()
	for name := range selected.Programs {
		if strings.HasPrefix(name, "workload_compat_") != compat {
			delete(selected.Programs, name)
		}
	}
	return ebpf.NewCollection(selected)
}

func lacksWorkloadCookie(err error) bool {
	var verifier *ebpf.VerifierError
	if !errors.As(err, &verifier) {
		return false
	}
	for _, line := range verifier.Log {
		if (strings.Contains(line, "unknown func") || strings.Contains(line, "invalid func") || strings.Contains(line, "cannot use helper")) &&
			(strings.Contains(line, "get_netns_cookie#122") || strings.Contains(line, "unknown#122")) {
			return true
		}
	}
	return false
}

func (w *workloadsCollector) setAddresses(addresses []netip.Addr) error {
	m := w.collection.Maps["workload_config"]
	if !w.compat {
		return m.Put(uint32(0), w.config)
	}
	if len(addresses) > 1024 {
		return fmt.Errorf("workload address map capacity exceeded: %d", len(addresses))
	}
	local := w.collection.Maps["workload_local"]
	next := w.config
	next.Generation ^= 1
	var key workloadAddress
	var value uint8
	var inactive []workloadAddress
	it := local.Iterate()
	for it.Next(&key, &value) {
		if key.Generation == next.Generation {
			inactive = append(inactive, key)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, key := range inactive {
		if err := local.Delete(key); err != nil {
			return err
		}
	}
	for _, addr := range addresses {
		if err := local.Put(workloadAddress{IP: addr.As16(), Generation: next.Generation}, uint8(1)); err != nil {
			return err
		}
	}
	if err := m.Put(uint32(0), next); err != nil {
		return err
	}
	w.config = next
	return nil
}

func (w *workloadsCollector) Close() {
	w.cgroupTrace.Close()
	w.watcher.Close()
	w.programs.Close()
	w.tcpEdges.Close()
	w.unixEdges.Close()
	if w.paths != nil {
		w.paths.Close()
	}
	for _, l := range w.links {
		_ = l.Close()
	}
	w.collection.Close()
}

var unsafeWorkloadName = regexp.MustCompile(`[^a-zA-Z0-9_.@:-]`)

func (w *workloadsCollector) resolveTracedName(id uint64, now time.Time) string {
	if label := w.names[id]; label != "" {
		return label
	}
	if w.cgroupTrace != nil {
		if label, ok := w.cgroupTrace.lookup(id, w.root); ok && label != "" {
			if w.names == nil {
				w.names = make(map[uint64]string)
			}
			if w.seen == nil {
				w.seen = make(map[uint64]time.Time)
			}
			w.names[id] = label
			w.seen[id] = now
			if len(w.names) > maxCachedCgroups {
				w.pruneCachedNames(now, map[uint64]bool{id: true})
			}
			return label
		}
	}
	return ""
}

func (w *workloadsCollector) groupName(id uint64) string {
	if label := w.resolveTracedName(id, time.Now()); label != "" {
		return label
	}
	if id == 1 {
		return "root-cgroup"
	}
	return unknownCgroupLabel
}

func (w *workloadsCollector) drainObserved(now time.Time) bool {
	observed, overflow := w.watcher.drain()
	if len(observed) == 0 {
		return overflow
	}
	if w.names == nil {
		w.names = make(map[uint64]string)
	}
	if w.seen == nil {
		w.seen = make(map[uint64]time.Time)
	}
	for id, entry := range observed {
		if entry.label == "" {
			continue
		}
		if prev, ok := w.seen[id]; !ok || !entry.seen.Before(prev) {
			w.names[id] = entry.label
			w.seen[id] = entry.seen
		}
	}
	w.pruneCachedNames(now, nil)
	return overflow
}

func (w *workloadsCollector) pruneCachedNames(now time.Time, wanted map[uint64]bool) {
	if len(w.names) <= maxCachedCgroups {
		return
	}
	for id, stamp := range w.seen {
		if !wanted[id] && now.Sub(stamp) >= cachedCgroupTTL {
			delete(w.names, id)
			delete(w.seen, id)
		}
	}
	if len(w.names) <= maxCachedCgroups {
		return
	}
	type candidate struct {
		id     uint64
		stamp  time.Time
		wanted bool
	}
	ranked := make([]candidate, 0, len(w.names))
	for id := range w.names {
		ranked = append(ranked, candidate{id: id, stamp: w.seen[id], wanted: wanted[id]})
	}
	slices.SortFunc(ranked, func(a, b candidate) int {
		if a.wanted != b.wanted {
			if a.wanted {
				return -1
			}
			return 1
		}
		if a.stamp.After(b.stamp) {
			return -1
		}
		if a.stamp.Before(b.stamp) {
			return 1
		}
		if a.id < b.id {
			return -1
		}
		if a.id > b.id {
			return 1
		}
		return 0
	})
	for _, item := range ranked[maxCachedCgroups:] {
		delete(w.names, item.id)
		delete(w.seen, item.id)
	}
}

func (w *workloadsCollector) refreshNames(now time.Time, wanted map[uint64]bool) error {
	w.refreshed = now // Rate limit failed scans and misses as well as successful scans.
	root := w.root
	if root == "" {
		root = cgroupRoot
	}
	_ = w.drainObserved(now)
	names := make(map[uint64]string)
	seen := make(map[uint64]time.Time)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path != root && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			if path != root && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		label := workloadLabel(root, path, st.Ino)
		if wanted[st.Ino] || len(names) < maxCachedCgroups-len(wanted) {
			names[st.Ino] = label
			seen[st.Ino] = now
		}
		return nil
	})
	if err == nil {
		type retained struct {
			id     uint64
			stamp  time.Time
			wanted bool
		}
		var extras []retained
		for id, stamp := range w.seen {
			if _, ok := names[id]; ok {
				continue
			}
			if w.names[id] == "" || now.Sub(stamp) >= cachedCgroupTTL {
				continue
			}
			extras = append(extras, retained{id: id, stamp: stamp, wanted: wanted[id]})
		}
		slices.SortFunc(extras, func(a, b retained) int {
			if a.wanted != b.wanted {
				if a.wanted {
					return -1
				}
				return 1
			}
			if a.stamp.After(b.stamp) {
				return -1
			}
			if a.stamp.Before(b.stamp) {
				return 1
			}
			if a.id < b.id {
				return -1
			}
			if a.id > b.id {
				return 1
			}
			return 0
		})
		for _, item := range extras {
			if len(names) >= maxCachedCgroups {
				break
			}
			names[item.id] = w.names[item.id]
			seen[item.id] = item.stamp
		}
		w.names, w.seen = names, seen
		if w.paths != nil {
			w.containerTopology = w.paths.refresh(names)
		}
	}
	return err
}

func (w *workloadsCollector) read(stamp time.Time) (map[string]Traffic, string, uint64) {
	state := "healthy"
	now := time.Now()
	overflow := w.drainObserved(now)
	current := uint64(stamp.UnixNano() / int64(captureSlice))
	type bucket struct{ Stamp, Group uint64 }
	var key bucket
	var counts Traffic
	var consumed []bucket
	result := make(map[string]Traffic)
	groups := make(map[uint64]Traffic)
	wanted := make(map[uint64]bool)
	missing := false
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
		groups[key.Group] = groups[key.Group].add(counts)
		wanted[key.Group] = true
		missing = missing || w.resolveTracedName(key.Group, now) == ""
	}
	elapsed := now.Sub(w.refreshed)
	if w.refreshed.IsZero() || elapsed >= time.Minute || ((missing || overflow) && elapsed >= 10*time.Second) {
		if w.refreshNames(now, wanted) != nil {
			state = "partial"
		}
	}
	for id, count := range groups {
		label := w.groupName(id)
		result[label] = result[label].add(count)
	}
	if iter.Err() != nil || len(consumed) >= int(m.MaxEntries()) {
		state = "partial"
	}
	for _, key := range consumed {
		if m.Delete(key) != nil {
			state = "partial"
		}
	}
	var lost []struct{ Stamp, Packets uint64 }
	var dropped uint64
	if err := w.collection.Maps["workload_lost"].Lookup(uint32(current%32), &lost); err != nil {
		state = "partial"
	} else {
		for _, cpu := range lost {
			if cpu.Stamp == current {
				dropped += cpu.Packets
			}
		}
		if dropped > 0 {
			state = "partial"
		}
	}
	return result, state, dropped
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
