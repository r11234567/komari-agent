package trafficwatch

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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
	w, err := openWorkloads(iface.Index, time.Now().UnixNano()-mono, interfaceAddresses(iface), true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.programs == nil {
		t.Fatal("socket creator hooks unavailable")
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
	it := w.programs.col.Maps["program_bytes"].Iterate()
	for it.Next(&k, &c) {
		if strings.TrimRight(string(k.Comm[:]), "\x00") == "python3" {
			total += c.TX
		}
	}
	if it.Err() != nil || total != 8*1028 {
		t.Fatalf("python3 sent %d bytes, want %d: %v", total, 8*1028, it.Err())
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
