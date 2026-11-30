package trafficwatch

import (
	_ "embed"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

//go:embed testdata/local_exchange_fixture.py
var localFixture string

func TestDirectedLocalExchanges(t *testing.T) {
	if os.Getenv("KOMARI_TEST_EXCHANGES") != "1" {
		t.Skip("isolated service cgroup fixture")
	}
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	mono, err := bootNanos()
	if err != nil {
		t.Fatal(err)
	}
	// Center the test in its own 30s slice even if wall clock is on a boundary.
	at := time.Now().Truncate(captureSlice).Add(5 * time.Second)
	w, err := openWorkloads(iface.Index, at.UnixNano()-mono, interfaceAddresses(iface), true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.tcpEdges == nil || w.unixEdges == nil {
		t.Fatal("missing required fixture capability")
	}
	if err := w.refreshNames(time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("python3", "-c", localFixture, os.Getenv("KOMARI_TEST_GROUPS"), t.TempDir()).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	s := w.readExchanges(at)
	want := map[exchangeKey]uint64{
		{"entry.service", "nginx.service", "tcp"}: 1024, {"nginx.service", "entry.service", "tcp"}: 1573, {"nginx.service", "backend.service", "unix"}: 1024, {"backend.service", "nginx.service", "unix"}: 1573}
	for _, r := range s.Rows {
		if want[r.exchangeKey] != r.Bytes {
			t.Fatalf("unexpected exchange: %+v", s)
		}
		delete(want, r.exchangeKey)
	}
	if len(want) != 0 || s.TCP != "healthy" || s.Unix != "healthy" {
		t.Fatalf("missing %+v; got %+v", want, s)
	}
}
