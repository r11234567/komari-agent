package trafficwatch

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/statelock"
)

// Put the traffic generator in its own cgroup before it opens any sockets.
// The selected interface can also carry kernel traffic from other cgroups.
func workloadFixtureGroup(t *testing.T) (*os.File, uint64) {
	t.Helper()
	path, err := os.MkdirTemp(cgroupRoot, "komari-workload-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return f, info.Sys().(*syscall.Stat_t).Ino
}

func runWorkloadGenerator(t *testing.T, group *os.File, code string) {
	t.Helper()
	cmd := exec.Command("python3", "-c", code)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(group.Fd())}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("traffic generator: %v: %s", err, out)
	}
}

func workloadFixtureTotals(t *testing.T, w *workloadsCollector) map[uint64]Traffic {
	t.Helper()
	totals := make(map[uint64]Traffic)
	var key struct{ Stamp, Group uint64 }
	var count Traffic
	it := w.collection.Maps["workload_bytes"].Iterate()
	for it.Next(&key, &count) {
		totals[key.Group] = totals[key.Group].add(count)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return totals
}

func TestWorkloadHooksCountSelectedInterfaceAndExcludeLoopback(t *testing.T) {
	if os.Getenv("KOMARI_TEST_WORKLOAD_INNER") == "1" {
		iface, err := net.InterfaceByName("dummy0")
		if err != nil {
			t.Fatal(err)
		}
		mono, err := bootNanos()
		if err != nil {
			t.Fatal(err)
		}
		offset := time.Now().UnixNano() - mono
		w, err := openWorkloads(iface.Index, offset, interfaceAddresses(iface), os.Getenv("KOMARI_FORCE_ADDRESS_MATCH") == "1")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		backend := "cookie"
		if w.compat {
			backend = "address"
		}
		t.Logf("workload backend: %s", backend)
		if want := os.Getenv("KOMARI_EXPECT_WORKLOAD_BACKEND"); want != "" && want != backend {
			t.Fatalf("workload backend %s, want %s", backend, want)
		}
		d, err := startDropCollector(iface.Index, offset)
		if err != nil {
			t.Fatalf("%+v", err)
		}
		defer d.Close()
		firewall := exec.Command("nft", "-f", "-")
		firewall.Stdin = strings.NewReader("table ip test_komari {\nchain input {\ntype filter hook input priority 0;\nudp dport 29125 drop;\n}\n}\n")
		if out, err := firewall.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		code := `import socket, struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("127.0.0.1",0))
for _ in range(8): s.sendto(b'x'*1000, s.getsockname())
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for _ in range(8): u.sendto(b'x'*1000,("192.0.2.2",29124))
listener=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
listener.bind(("192.0.2.1",29124))
listener.settimeout(2)
raw=socket.socket(socket.AF_PACKET,socket.SOCK_RAW)
raw.bind(("fixture0",0))
ip=struct.pack('!BBHHHBBH4s4s',69,0,1028,1,0,64,17,0,socket.inet_aton('192.0.2.2'),socket.inet_aton('192.0.2.1'))
cs=sum(struct.unpack('!10H',ip)); cs=(cs&65535)+(cs>>16); cs=(cs&65535)+(cs>>16)
ip=ip[:10]+struct.pack('!H',cs^65535)+ip[12:]
eth=bytes.fromhex('0200000000010200000000020800')
for port in (29124,29125):
 for _ in range(8): raw.send(eth+ip+struct.pack('!HHHH',31000,port,1008,0)+b'x'*1000)
for _ in range(8): assert len(listener.recv(2048))==1000
lo=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
lo.bind(("::1",0))
for _ in range(8): lo.sendto(b'x'*1000,lo.getsockname())
v6=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
for _ in range(8): v6.sendto(b'x'*1000,("2001:db8::2",29124))
listener6=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
listener6.bind(("2001:db8::1",29124))
listener6.settimeout(2)
src=socket.inet_pton(socket.AF_INET6,"2001:db8::2")
dst=socket.inet_pton(socket.AF_INET6,"2001:db8::1")
datagram=struct.pack("!HHHH",31000,29124,1008,0)+b'x'*1000
pseudo=src+dst+struct.pack("!I3xB",len(datagram),17)+datagram
v6sum=sum(struct.unpack("!"+"H"*(len(pseudo)//2),pseudo))
while v6sum>>16: v6sum=(v6sum&65535)+(v6sum>>16)
datagram=datagram[:6]+struct.pack("!H",(v6sum^65535) or 65535)+datagram[8:]
frame=bytes.fromhex("02000000000102000000000286dd")+struct.pack("!IHBB",6<<28,len(datagram),17,64)+src+dst+datagram
for _ in range(8): raw.send(frame)
for _ in range(8): assert len(listener6.recv(2048))==1000
`
		group, id := workloadFixtureGroup(t)
		control, controlID := workloadFixtureGroup(t)
		runWorkloadGenerator(t, control, `import socket
socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'x'*44,("192.0.2.2",29124))`)
		before := time.Now().UTC().Truncate(captureSlice)
		runWorkloadGenerator(t, group, code)
		totals := workloadFixtureTotals(t, w)
		sum := totals[id]
		const expected = 8 * (1028 + 1048)
		if sum != (Traffic{RX: expected, TX: expected}) || totals[controlID] != (Traffic{TX: 44 + 28}) {
			t.Fatalf("selected-interface/loopback socket totals: fixture=%d control=%d totals=%+v", id, controlID, totals)
		}
		after := time.Now().UTC().Truncate(captureSlice)
		dropped, err := d.read(before)
		if err != nil {
			t.Fatal(err)
		}
		if !after.Equal(before) {
			tail, err := d.read(after)
			if err != nil {
				t.Fatal(err)
			}
			dropped += tail
		}
		if dropped != 8*(1000+28) {
			t.Fatalf("firewall drop total: %d", dropped)
		}
		if w.compat {
			if err := w.setAddresses([]netip.Addr{netip.MustParseAddr("2001:db8::1")}); err != nil {
				t.Fatal(err)
			}
			runWorkloadGenerator(t, group, code)
			after := workloadFixtureTotals(t, w)
			got := after[id]
			if got.TX-sum.TX != 8*1048 || got.RX-sum.RX != 8*1048 || after[controlID] != totals[controlID] {
				t.Fatalf("address change: fixture=%d control=%d before=%+v after=%+v", id, controlID, totals, after)
			}
		}
		state := t.TempDir()
		if err := os.Chmod(state, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg, err := ManagedConfig(state, iface.Name)
		if err != nil {
			t.Fatal(err)
		}
		release, err := statelock.Acquire(filepath.Join(state, "collector.lock"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := RunManaged(ctx, cfg, func(string, string) { t.Error("second writer became ready"); cancel() }); err == nil {
			t.Fatal("helper did not honor collector.lock")
		}
		release()
		if err := RunManaged(ctx, cfg, func(string, string) { cancel() }); err != nil {
			t.Fatalf("handoff after releasing old writer: %v", err)
		}
		return
	}
	if os.Getenv("KOMARI_TEST_WORKLOAD") != "1" {
		t.Skip("requires isolated Linux network namespace and cgroup BPF")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Both veth ends live in this namespace. The peer addresses stay
	// unassigned; fixture0 injects the inbound frames.
	cmd := exec.Command("unshare", "--net", "--", "bash", "-ceu", `
ip link set lo up
ip link add dummy0 type veth peer name fixture0
ip link set dummy0 address 02:00:00:00:00:01
ip link set fixture0 address 02:00:00:00:00:02
ip addr add 192.0.2.1/24 dev dummy0
ip -6 addr add 2001:db8::1/64 dev dummy0 nodad
ip link set dummy0 up
ip link set fixture0 up
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev dummy0
ip -6 neigh replace 2001:db8::2 lladdr 02:00:00:00:00:02 dev dummy0
exec env KOMARI_TEST_WORKLOAD_INNER=1 "$1" -test.run '^TestWorkloadHooksCountSelectedInterfaceAndExcludeLoopback$' -test.v
`, "fixture", exe)
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", data, err)
	} else {
		t.Logf("%s", data)
	}
}
