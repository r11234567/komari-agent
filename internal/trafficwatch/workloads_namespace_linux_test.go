package trafficwatch

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/statelock"
)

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
		w, err := startWorkloads(iface.Index, time.Now().UnixNano()-mono)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		d, err := startDropCollector(iface.Index, time.Now().UnixNano()-mono)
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
`
		before := time.Now().UTC().Truncate(captureSlice)
		if out, err := exec.Command("python3", "-c", code).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		var key struct{ Stamp, Group uint64 }
		var count, sum Traffic
		it := w.collection.Maps["workload_bytes"].Iterate()
		for it.Next(&key, &count) {
			sum = sum.add(count)
		}
		if it.Err() != nil || sum.TX != 8*(1000+28) || sum.RX != 8*(1000+28) {
			t.Fatalf("selected-interface/loopback socket totals: %+v (error %v)", sum, it.Err())
		}
		after := time.Now().UTC().Truncate(captureSlice)
		dropped := d.read(before)
		if !after.Equal(before) {
			dropped += d.read(after)
		}
		if dropped != 8*(1000+28) {
			t.Fatalf("firewall drop total: %d", dropped)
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
	// A veth pair with one end in a sibling namespace makes the remote
	// address nonlocal to the sender's routing table.
	cmd := exec.Command("unshare", "--net", "--", "bash", "-ceu", `
ip link set lo up
ip link add dummy0 type veth peer name fixture0
sysctl -qw net.ipv6.conf.dummy0.disable_ipv6=1 net.ipv6.conf.fixture0.disable_ipv6=1
ip link set dummy0 address 02:00:00:00:00:01
ip link set fixture0 address 02:00:00:00:00:02
ip addr add 192.0.2.1/24 dev dummy0
ip link set dummy0 up
ip link set fixture0 up
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 dev dummy0
exec env KOMARI_TEST_WORKLOAD_INNER=1 "$1" -test.run '^TestWorkloadHooksCountSelectedInterfaceAndExcludeLoopback$' -test.v
`, "fixture", exe)
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", data, err)
	} else {
		t.Logf("%s", data)
	}
}
