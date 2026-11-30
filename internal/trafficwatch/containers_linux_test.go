package trafficwatch

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestContainerPathsWithoutNamespacePrivileges(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_CONTAINER_PATHS")
	if dir == "" {
		t.Skip("isolated bridge path fixture")
	}
	status, _ := os.ReadFile("/proc/self/status")
	if !strings.Contains(string(status), "CapBnd:\t000000c000001000") {
		t.Fatal("not the production bounding set")
	}
	iface, err := net.InterfaceByName("upl0")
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
	if w.paths == nil || w.paths.limited || !w.containerTopology {
		t.Fatalf("container capture unavailable: topology %v", w.containerTopology)
	}
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	workloads, _, _ := w.read(at)
	summary := w.paths.read(at, w)
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	want := map[containerKey]Traffic{{a, "uplink", ""}: {TX: 828}, {a, "host_service", "nginx.service"}: {RX: 828}, {a, "container_peer", b}: {TX: 828}, {b, "container_peer", a}: {RX: 828}}
	want[containerKey{b, "uplink", ""}] = Traffic{TX: 828}
	expectedState := "healthy"
	if os.Getenv("KOMARI_PATH_VARIANTS") == "1" {
		want[containerKey{a, "vpn", ""}] = Traffic{TX: 828}
		want[containerKey{a, "unknown", ""}] = Traffic{TX: 828}
		expectedState = "partial"
	}
	for _, r := range summary.Rows {
		if want[r.containerKey] != r.Bytes {
			t.Fatalf("unexpected row %+v, all %+v", r, summary)
		}
		delete(want, r.containerKey)
	}
	if len(want) != 0 || summary.State != expectedState {
		t.Fatalf("missing %+v: %+v", want, summary)
	}
	if os.Getenv("KOMARI_REAL_PULL") == "1" {
		if workloads["docker.service"].RX+workloads["containerd.service"].RX < 1<<20 {
			t.Fatalf("image layer absent from host runtime RX: %+v", workloads)
		}
	} else if workloads["docker.service"].TX != 828 {
		t.Fatalf("host runtime download connection was not counted under docker.service: %+v", workloads)
	}
}
func TestDockerMetadataRejectsEscapes(t *testing.T) {
	id := strings.Repeat("a", 64)
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, id), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte(`{"Name":"/must-not-read","ID":"`+id+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, id, "config.v2.json")
	if err := os.Symlink(outside, config); err != nil {
		t.Fatal(err)
	}
	if dockerName(root, id) != "" || dockerName(root, "../"+id) != "" {
		t.Fatal("followed unsafe path")
	}
	if os.Geteuid() == 0 {
		if err := os.Remove(config); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(config, []byte(`{"Name":"/watchtower","ID":"`+id+`"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if dockerName(root, id) != "watchtower" {
			t.Fatal("could not resolve verified name")
		}
	}
}
