package trafficwatch

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRealProxyLocalExchanges(t *testing.T) {
	root := os.Getenv("KOMARI_TEST_PROXY_PATH")
	if root == "" {
		t.Skip("requires isolated real proxy applications")
	}
	iface, err := net.InterfaceByName("public0")
	if err != nil {
		t.Fatal(err)
	}
	mono, err := bootNanos()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Truncate(captureSlice).Add(time.Second)
	w, err := openWorkloads(iface.Index, at.UnixNano()-mono, interfaceAddresses(iface), true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.tcpEdges == nil || w.unixEdges == nil {
		t.Fatal("both local transports required in this fixture")
	}
	if err := os.WriteFile(filepath.Join(root, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(root, "done")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("request timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
	work, _, _ := w.read(at)
	s := w.readExchanges(at)
	by := map[exchangeKey]uint64{}
	for _, r := range s.Rows {
		by[r.exchangeKey] += r.Bytes
	}
	if work["xray.service"].TX < 65536 || work["nginx.service"] != (Traffic{}) || work["backend.service"] != (Traffic{}) ||
		by[exchangeKey{"xray.service", "nginx.service", "tcp"}] == 0 || by[exchangeKey{"nginx.service", "xray.service", "tcp"}] < 65536 ||
		by[exchangeKey{"nginx.service", "backend.service", "unix"}] == 0 || by[exchangeKey{"backend.service", "nginx.service", "unix"}] < 65536 {
		t.Fatalf("interface workloads: %+v; local exchanges: %+v", work, s)
	}
	t.Logf("public socket workload: %+v; local exchanges: %+v", work, s.Rows)
}
