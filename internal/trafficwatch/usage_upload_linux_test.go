package trafficwatch

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestColdWindowUploadStaysWithinEnrollment(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	t0 := time.Now().UTC().Truncate(captureSlice).Add(-5 * time.Minute)
	w := usageWindow{}
	var ev snapshot
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("2001:db8::10")
	var ring []observation
	for i := range 10 {
		a := t0.Add(time.Duration(i) * captureSlice)
		ring = append(ring, observation{sample: sample{Start: a, End: a.Add(captureSlice),
			InterfaceTotals: &Traffic{RX: 310_000_000, TX: 300_000_000},
			RX:              map[netip.Addr]uint64{src: 300_000_000}, TX: map[netip.Addr]uint64{dst: 300_000_000}}})
		ev = w.observe(ring, "eth0", "ebpf")
	}
	if ev.ID == "" || !ev.Partial || !ev.Start.Equal(t0) {
		t.Fatal(ev)
	}
	b, e := json.Marshal(ev)
	if e != nil {
		t.Fatal(e)
	}
	name := "event-" + ev.ID + ".json"
	if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
		t.Fatal(e)
	}
	req, e := ReadUpload(root, name, t0, time.Now())
	if e != nil || req.GetIncident() == nil {
		t.Fatalf("missing current enrollment: %v %v", req, e)
	}
	event := req.GetIncident()
	if len(event.IngressSources) != 1 || event.IngressSources[0].Ip != src.String() || event.IngressSources[0].Bytes != 3_000_000_000 ||
		len(event.EgressDestinations) != 1 || event.EgressDestinations[0].Ip != dst.String() || event.EgressDestinations[0].Bytes != 3_000_000_000 ||
		event.Other.GetRxBytes() != 100_000_000 || event.Other.GetTxBytes() != 0 {
		t.Fatalf("incorrect uploaded evidence: %v", event)
	}
	req, e = ReadUpload(root, name, t0.Add(time.Second), time.Now())
	if e != nil || req != nil {
		t.Fatalf("accepted prior enrollment: %v %v", req, e)
	}
}
