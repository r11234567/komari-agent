package trafficwatch

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSocketCreatorReducedPrivileges(t *testing.T) {
	if os.Getenv("KOMARI_TEST_CREATOR") != "1" {
		t.Skip("requires cgroup BPF in an isolated network namespace")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"CapEff:", "CapBnd:"} {
		if !strings.Contains(string(status), k+"\t000000c000001000") {
			t.Fatal("wrong helper capabilities: " + k)
		}
	}
	iface, err := net.InterfaceByName("detail0")
	if err != nil {
		t.Fatal(err)
	}
	mono, err := bootNanos()
	if err != nil {
		t.Fatal(err)
	}
	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 12345}
	old, err := net.DialUDP("udp4", nil, peer)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	w, err := openWorkloads(iface.Index, time.Now().UnixNano()-mono, interfaceAddresses(iface), true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.programs == nil {
		t.Fatal("socket creator hooks unavailable")
	}
	if _, err := old.Write(make([]byte, 200)); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("python3", "-c", `import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i in range(8): s.sendto(b'K'*1000,('192.0.2.2',12345))`).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	var k struct {
		Stamp, Group   uint64
		Comm           [16]byte
		PID, Pad       uint32
		ObservedBootNS uint64
	}
	var c Traffic
	var total uint64
	stamps := map[uint64]bool{}
	it := w.programs.col.Maps["program_bytes"].Iterate()
	for it.Next(&k, &c) {
		stamps[k.Stamp] = true
		if strings.TrimRight(string(k.Comm[:]), "\x00") == "python3" {
			total += c.TX
		}
	}
	if it.Err() != nil || total != 8*1028 {
		t.Fatalf("python3 sent %d bytes, want %d: %v", total, 8*1028, it.Err())
	}
	var summary programSummary
	var workloads map[string]Traffic
	var stamp time.Time
	for _, slot := range slices.Sorted(maps.Keys(stamps)) {
		stamp = time.Unix(0, int64(slot)*int64(captureSlice)).UTC()
		parent, state, lost := w.read(stamp)
		if state != "healthy" || lost != 0 {
			t.Fatalf("workload scan: %s, lost %d", state, lost)
		}
		summary.merge(w.readPrograms(stamp, parent))
		workloads = addWorkloadCounts(workloads, parent)
	}
	if summary.Coverage == nil || summary.Coverage.Identified.TX != 8*1028 || summary.Coverage.Unidentified.TX != 228 || summary.Coverage.LostPackets != 0 || summary.State != "healthy" {
		t.Fatalf("unexpected process coverage: %+v (%+v)", summary, summary.Coverage)
	}
	hour := stamp.Truncate(time.Hour)
	segment := uuid.NewString()
	value := hourSummary{Hour: hour, Through: stamp.Add(time.Second), Segment: segment, Programs: summary, Workloads: workloads}
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := "segment-" + hour.Format("20060102T15") + "-" + segment + ".json"
	if err := os.WriteFile(filepath.Join(dir, file), body, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	req, err := ReadUpload(root, file, hour, stamp)
	if err != nil {
		t.Fatal(err)
	}
	record := req.GetSegment()
	if len(record.GetSocketPrograms()) != 1 || record.SocketPrograms[0].Comm != "python3" ||
		record.GetSocketProgramCoverage().GetUnidentified().GetTxBytes() != 228 {
		t.Fatalf("unexpected wire record: %v", record)
	}
}

func TestProgramCoverageChecksBytesPerWorkloadAndDirection(t *testing.T) {
	parents := map[string]Traffic{
		"root-cgroup": {RX: 12, TX: 8}, "session-1.scope": {RX: 6}, "nginx.service": {TX: 9},
	}
	if !programCoverageMatches(parents, map[string]Traffic{"root-cgroup": {RX: 12, TX: 8}, "session-1.scope": {RX: 6}}) {
		t.Fatal("background traffic with no socket identity still belongs to the counted bytes")
	}
	if programCoverageMatches(parents, map[string]Traffic{"root-cgroup": {RX: 13, TX: 8}, "session-1.scope": {RX: 5}}) {
		t.Fatal("netting out dropped and excess bytes concealed a per-workload discrepancy")
	}
	if programCoverageMatches(parents, map[string]Traffic{"root-cgroup": {RX: 12, TX: 8}, "session-1.scope": {RX: 6}, "cgroup-123": {TX: 1}}) {
		t.Fatal("a byte with no parent was not detected")
	}
}
func TestBoundSocketPrograms(t *testing.T) {
	s := programSummary{State: "healthy"}
	for i := 0; i < 128; i++ {
		s.merge(programSummary{State: "healthy", Rows: []programRow{{"root-cgroup", string(rune(i + 40)), Traffic{TX: uint64(i + 1)}}}})
	}
	total := s.Other.TX
	for _, r := range s.Rows {
		total += r.Bytes.TX
	}
	if len(s.Rows) != 16 || total != 128*129/2 || s.Rows[0].Bytes.TX != 128 {
		t.Fatalf("%+v", s)
	}
	s.merge(programSummary{State: "unavailable"})
	if s.State != "partial" {
		t.Fatal(s.State)
	}
}

func TestSameSecondCreatorAndPIDReuse(t *testing.T) {
	if !priorProcessTick(101, 1_025_000_000, 100) || priorProcessTick(102, 1_025_000_000, 100) || priorProcessTick(103, 1_025_000_000, 100) || priorProcessTick(0, 1, 0) {
		t.Fatal("creator start time proof")
	}
}

func TestProgramSummaryLimitReservesUnknownSlots(t *testing.T) {
	s := programSummary{State: "healthy"}
	var wantTotal uint64
	for i := 0; i < 20; i++ {
		tx := uint64(1000 + i)
		wantTotal += tx
		s.Rows = append(s.Rows, programRow{"root-cgroup", fmt.Sprintf("rootproc%02d", i), Traffic{TX: tx}})
	}
	for i := 0; i < 4; i++ {
		tx := uint64(10 + i)
		wantTotal += tx
		s.Rows = append(s.Rows, programRow{unknownCgroupLabel, fmt.Sprintf("unk%d", i), Traffic{TX: tx}})
	}
	s.limit()
	if len(s.Rows) != 16 {
		t.Fatalf("len(s.Rows) = %d, want 16", len(s.Rows))
	}
	unknownCount := 0
	rootCount := 0
	gotTotal := s.Other.TX
	for _, r := range s.Rows {
		gotTotal += r.Bytes.TX
		if r.Workload == unknownCgroupLabel {
			unknownCount++
		} else if r.Workload == "root-cgroup" {
			rootCount++
		}
	}
	if unknownCount != 4 || rootCount != 12 {
		t.Fatalf("got unknown=%d root=%d, want unknown=4 root=12", unknownCount, rootCount)
	}
	if gotTotal != wantTotal {
		t.Fatalf("total bytes mismatch: got %d, want %d", gotTotal, wantTotal)
	}
}
