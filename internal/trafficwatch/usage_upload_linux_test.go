package trafficwatch

import (
	"encoding/json"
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
	for i := range 10 {
		a := t0.Add(time.Duration(i) * captureSlice)
		ev = w.observe(sample{Start: a, End: a.Add(captureSlice), InterfaceTotals: &Traffic{RX: 310000000, TX: 300000000}}, "eth0", "ebpf")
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
	req, e = ReadUpload(root, name, t0.Add(time.Second), time.Now())
	if e != nil || req != nil {
		t.Fatalf("accepted prior enrollment: %v %v", req, e)
	}
}
