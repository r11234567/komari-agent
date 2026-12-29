package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed ebpf/programs_bpfel.o
var programsLE []byte

//go:embed ebpf/programs_bpfeb.o
var programsBE []byte

type programCollector struct {
	col   *ebpf.Collection
	links []link.Link
}

func (p *programCollector) Close() {
	if p == nil {
		return
	}
	for _, l := range p.links {
		l.Close()
	}
	p.col.Close()
}
func openPrograms(w *workloadsCollector) (*programCollector, error) {
	object := programsLE
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		object = programsBE
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	for name := range spec.Programs {
		if name != "remember_creator" && strings.HasPrefix(name, "workload_compat_") != w.compat {
			delete(spec.Programs, name)
		}
	}
	delete(spec.Maps, "workload_lost")
	delete(spec.Maps, "workload_bytes")
	col, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{"workload_config": w.collection.Maps["workload_config"], "workload_local": w.collection.Maps["workload_local"]}})
	if err != nil {
		return nil, err
	}
	p := &programCollector{col: col}
	cg, err := os.Open(cgroupRoot)
	if err != nil {
		p.Close()
		return nil, err
	}
	defer cg.Close()
	for name, prog := range col.Programs {
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: prog, Attach: spec.Programs[name].AttachType})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		p.links = append(p.links, l)
	}
	return p, nil
}

func ambiguousWorkload(s string) bool {
	return s == "root-cgroup" ||
		strings.HasPrefix(s, "cgroup-") ||
		strings.HasPrefix(s, "session-") ||
		strings.HasSuffix(s, ":sessions") ||
		s == "systemd-run.scope" ||
		strings.HasSuffix(s, ".slice")
}

// AT_CLKTCK is the kernel ABI used by /proc/PID/stat, including on 32-bit hosts.
var procTicks = sync.OnceValue(func() uint64 {
	raw, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return 0
	}
	size := strconv.IntSize / 8
	word := func(b []byte) uint64 {
		if size == 4 {
			return uint64(binary.NativeEndian.Uint32(b))
		}
		return binary.NativeEndian.Uint64(b)
	}
	for len(raw) >= 2*size {
		if word(raw) == 17 {
			return word(raw[size:])
		}
		raw = raw[2*size:]
	}
	return 0
})

// Keep comm when the short-lived method is gone or PID reuse cannot be ruled
// out. /proc stat starttime is USER_HZ (100 on supported Linux targets).
func liveAPTMethod(pid uint32, observed uint64, comm string) bool {
	if comm != "http" && comm != "https" {
		return false
	}
	// Hold an open proc directory so stat and exe cannot refer to different PIDs.
	fd, err := unix.Open(fmt.Sprintf("/proc/%d", pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	dir := fmt.Sprintf("/proc/self/fd/%d", fd)
	exe, err := os.Readlink(dir + "/exe")
	if err != nil || (exe != "/usr/lib/apt/methods/http" && exe != "/usr/lib/apt/methods/https") {
		return false
	}
	raw, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return false
	}
	i := strings.LastIndexByte(string(raw), ')')
	if i < 0 {
		return false
	}
	fields := strings.Fields(string(raw[i+1:]))
	if len(fields) <= 19 {
		return false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	return err == nil && priorProcessTick(start, observed, procTicks())
}

func priorProcessTick(start, bootNS, hz uint64) bool {
	if hz == 0 || hz > 1000000 {
		return false
	}
	// Strict: same-tick PID reuse is indistinguishable, so retain the bare comm.
	tick := bootNS/1e9*hz + bootNS%1e9*hz/1e9
	return start < tick
}

func (w *workloadsCollector) readPrograms(stamp time.Time, parents map[string]Traffic) programSummary {
	if w.programs == nil {
		return programSummary{State: "unavailable"}
	}
	current := uint64(stamp.UnixNano() / int64(captureSlice))
	type key struct {
		Stamp, Group   uint64
		Comm           [16]byte
		PID, Pad       uint32
		ObservedBootNS uint64
	}
	var k key
	var v Traffic
	m := w.programs.col.Maps["program_bytes"]
	it := m.Iterate()
	var consumed []key
	totals := map[programKey]Traffic{}
	seen := map[string]Traffic{}
	s := programSummary{State: "healthy", Coverage: &programCoverage{}}
	for it.Next(&k, &v) {
		if k.Stamp > current {
			continue
		}
		consumed = append(consumed, k)
		if k.Stamp != current {
			continue
		}
		name := w.groupName(k.Group)
		if !ambiguousWorkload(name) {
			continue
		}
		// An unnamed entry still proves the program probe counted the bytes.
		seen[name] = seen[name].add(v)
		proc := unsafeWorkloadName.ReplaceAllString(string(bytes.TrimRight(k.Comm[:], "\x00")), "_")
		if k.PID != 0 && liveAPTMethod(k.PID, k.ObservedBootNS, proc) {
			proc = "apt-" + proc
		}
		if proc == "" {
			s.Coverage.Unidentified = s.Coverage.Unidentified.add(v)
			continue
		}
		pair := programKey{name, proc}
		totals[pair] = totals[pair].add(v)
		s.Coverage.Identified = s.Coverage.Identified.add(v)
	}
	if it.Err() != nil {
		s.State = "partial"
	}
	for _, k := range consumed {
		if m.Delete(k) != nil {
			s.State = "partial"
		}
	}
	if !programCoverageMatches(parents, seen) {
		s.State = "partial"
	}
	var loss []struct{ Stamp, Packets uint64 }
	if err := w.programs.col.Maps["program_lost"].Lookup(uint32(current%32), &loss); err != nil {
		s.State = "partial"
	}
	for _, cpu := range loss {
		if cpu.Stamp == current {
			s.Coverage.LostPackets += cpu.Packets
		}
	}
	if s.Coverage.LostPackets != 0 {
		s.State = "partial"
	}
	for pair, count := range totals {
		s.Rows = append(s.Rows, programRow{pair.Workload, pair.Comm, count})
	}
	s.limit()
	return s
}

func programCoverageMatches(parents, counted map[string]Traffic) bool {
	// Compare both directions per workload. Independent hooks can miss packets
	// and an excess in one workload must not cancel a deficit in another.
	for name, all := range parents {
		if ambiguousWorkload(name) && counted[name] != all {
			return false
		}
	}
	for name, all := range counted {
		if parents[name] != all {
			return false
		}
	}
	return true
}

const (
	maxProgramRows        = 16
	unknownProgramReserve = 6
)

func (s *programSummary) limit() {
	compareRows := func(a, b programRow) int {
		aa, bb := a.Bytes.RX+a.Bytes.TX, b.Bytes.RX+b.Bytes.TX
		if aa > bb {
			return -1
		}
		if aa < bb {
			return 1
		}
		if a.Workload != b.Workload {
			return strings.Compare(a.Workload, b.Workload)
		}
		return strings.Compare(a.Comm, b.Comm)
	}
	slices.SortFunc(s.Rows, compareRows)
	if len(s.Rows) <= maxProgramRows {
		return
	}
	picked := make([]bool, len(s.Rows))
	kept := make([]programRow, 0, maxProgramRows)
	unknownPicked := 0
	for i, r := range s.Rows {
		if r.Workload == unknownCgroupLabel && unknownPicked < unknownProgramReserve {
			picked[i] = true
			kept = append(kept, r)
			unknownPicked++
		}
	}
	for i, r := range s.Rows {
		if len(kept) >= maxProgramRows {
			break
		}
		if !picked[i] && r.Workload != unknownCgroupLabel {
			picked[i] = true
			kept = append(kept, r)
		}
	}
	for i, r := range s.Rows {
		if len(kept) >= maxProgramRows {
			break
		}
		if !picked[i] {
			picked[i] = true
			kept = append(kept, r)
		}
	}
	for i, r := range s.Rows {
		if !picked[i] {
			s.Other = s.Other.add(r.Bytes)
		}
	}
	slices.SortFunc(kept, compareRows)
	s.Rows = kept
}
func (s *programSummary) merge(v programSummary) {
	if s.State == "" {
		s.State = v.State
	} else if s.State != v.State {
		s.State = "partial"
	}
	s.Other = s.Other.add(v.Other)
	if v.Coverage != nil {
		if s.Coverage == nil {
			s.Coverage = &programCoverage{}
		}
		s.Coverage.Identified = s.Coverage.Identified.add(v.Coverage.Identified)
		s.Coverage.Unidentified = s.Coverage.Unidentified.add(v.Coverage.Unidentified)
		s.Coverage.LostPackets += v.Coverage.LostPackets
	}
	rows := map[programKey]Traffic{}
	for _, r := range append(s.Rows, v.Rows...) {
		k := programKey{r.Workload, r.Comm}
		rows[k] = rows[k].add(r.Bytes)
	}
	s.Rows = nil
	for k, c := range rows {
		s.Rows = append(s.Rows, programRow{k.Workload, k.Comm, c})
	}
	s.limit()
}
