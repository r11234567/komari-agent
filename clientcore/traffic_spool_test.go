package clientcore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTrafficSpoolRetainsUnacknowledgedSamplesAcrossRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pending")
	spool, closeSpool, err := openTrafficSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	for i := range 3 {
		if err := spool.add(&metricsv1.TrafficSample{ObservedAt: timestamppb.New(start.Add(time.Duration(i) * time.Second))}); err != nil {
			t.Fatal(err)
		}
	}
	stream := spool.state.Stream
	closeSpool()
	spool, closeSpool, err = openTrafficSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSpool()
	if spool.state.Stream != stream {
		t.Fatal("restart changed the stream identity")
	}
	samples, err := spool.batch(start)
	if err != nil || len(samples) != 3 || samples[2].Sequence != 3 {
		t.Fatalf("replayed samples: %v, %v", samples, err)
	}
	if err := spool.acknowledge(samples, 4); err == nil {
		t.Fatal("ACK outside the submitted batch was accepted")
	}
	if err := spool.acknowledge(samples, 2); err != nil {
		t.Fatal(err)
	}
	samples, err = spool.batch(start)
	if err != nil || len(samples) != 1 || samples[0].Sequence != 3 {
		t.Fatalf("partial ACK removed the wrong prefix: %v, %v", samples, err)
	}
}

func TestTrafficSpoolExpiryInformsPanel(t *testing.T) {
	spool, closeSpool, err := openTrafficSpool(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSpool()
	start := time.Now().UTC()
	expired := start.Add(-trafficSpoolWindow - time.Second)
	for _, at := range []time.Time{expired, start} {
		if err := spool.add(&metricsv1.TrafficSample{ObservedAt: timestamppb.New(at)}); err != nil {
			t.Fatal(err)
		}
	}
	samples, err := spool.batch(start)
	if err != nil || len(samples) != 1 || samples[0].Sequence != 2 || !samples[0].GapStartedAt.AsTime().Equal(expired) {
		t.Fatalf("missing expiry marker: %v, %v", samples, err)
	}
}

func TestTrafficSpoolDiscardsCorruptOversizedAndMalformedSamples(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pending")
	spool, closeSpool, err := openTrafficSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Millisecond)
	if err := spool.add(&metricsv1.TrafficSample{ObservedAt: timestamppb.New(start)}); err != nil {
		t.Fatal(err)
	}
	if err := spool.add(&metricsv1.TrafficSample{ObservedAt: timestamppb.New(start.Add(2 * time.Second))}); err != nil {
		t.Fatal(err)
	}
	closeSpool()

	// Inject corrupt sample 2 (overwriting valid sample 2), oversized sample 3, and malformed filename.
	if err := os.WriteFile(filepath.Join(dir, sampleFilename(2)), []byte("not-a-protobuf"), 0o600); err != nil {
		t.Fatal(err)
	}
	oversized := make([]byte, (16<<10)+1)
	if err := os.WriteFile(filepath.Join(dir, sampleFilename(3)), oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad-name.sample"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}

	spool, closeSpool, err = openTrafficSpool(dir)
	if err != nil {
		t.Fatalf("openTrafficSpool failed on corrupt samples: %v", err)
	}
	defer closeSpool()

	// Valid sample 1 must survive, and corrupt/oversized/malformed files must be removed.
	samples, err := spool.batch(start.Add(5 * time.Second))
	if err != nil || len(samples) != 1 || samples[0].Sequence != 1 {
		t.Fatalf("expected only valid sample 1 to survive: samples=%v err=%v", samples, err)
	}
	for _, name := range []string{sampleFilename(2), sampleFilename(3), "bad-name.sample"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("corrupt spool file %s was not removed: %v", name, err)
		}
	}

	// Next added sample must advance monotonically past discarded seq 3 and emit GapStartedAt.
	if err := spool.add(&metricsv1.TrafficSample{ObservedAt: timestamppb.New(start.Add(10 * time.Second))}); err != nil {
		t.Fatal(err)
	}
	samples, err = spool.batch(start.Add(10 * time.Second))
	if err != nil || len(samples) != 2 {
		t.Fatalf("unexpected batch after recovery: samples=%v err=%v", samples, err)
	}
	if samples[1].Sequence != 4 {
		t.Fatalf("expected sequence 4 after discarding seq 2 and 3, got %d", samples[1].Sequence)
	}
	if samples[1].GapStartedAt == nil {
		t.Fatal("expected GapStartedAt on next sample after discarding corrupt spool files")
	}
}

func TestTrafficSpoolEvictsOldestWhenTotalExceedsBudget(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "overbudget")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second)
	// Write enough valid ~15 KiB samples to exceed trafficSpoolBytes (16 MiB).
	pad := string(make([]byte, 15<<10))
	total := 0
	seq := uint64(0)
	for total <= trafficSpoolBytes+64<<10 {
		seq++
		sample := &metricsv1.TrafficSample{
			Sequence:   seq,
			ObservedAt: timestamppb.New(start.Add(time.Duration(seq) * time.Second)),
			BootId:     pad,
		}
		data, err := proto.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 16<<10 {
			t.Fatalf("test sample unexpectedly exceeds 16 KiB: %d", len(data))
		}
		if err := os.WriteFile(filepath.Join(dir, sampleFilename(seq)), data, 0o600); err != nil {
			t.Fatal(err)
		}
		total += len(data)
	}

	spool, closeSpool, err := openTrafficSpool(dir)
	if err != nil {
		t.Fatalf("openTrafficSpool failed on over-budget spool (%d bytes): %v", total, err)
	}
	defer closeSpool()
	if spool.bytes > trafficSpoolBytes {
		t.Fatalf("spool bytes %d exceeds budget %d after eviction", spool.bytes, trafficSpoolBytes)
	}
	if len(spool.pending) == 0 || spool.pending[0].sample.Sequence <= 1 {
		t.Fatalf("expected oldest samples to be evicted, first remaining seq=%v", func() any {
			if len(spool.pending) == 0 {
				return nil
			}
			return spool.pending[0].sample.Sequence
		}())
	}
	if spool.state.Gap.IsZero() {
		t.Fatal("expected gap marker to be recorded after evicting over-budget samples")
	}
	if spool.state.Sequence != seq {
		t.Fatalf("expected sequence %d, got %d", seq, spool.state.Sequence)
	}
}

func TestTrafficSpoolRecoversFromCorruptStateJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "corrupt-state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"stream":"abc","sequence":`), 0o600); err != nil {
		t.Fatal(err)
	}
	spool, closeSpool, err := openTrafficSpool(dir)
	if err != nil {
		t.Fatalf("openTrafficSpool failed on corrupt state.json: %v", err)
	}
	defer closeSpool()
	if spool.state.Stream == "" || spool.state.Stream == "abc" {
		t.Fatalf("expected fresh stream UUID after corrupt state.json, got %q", spool.state.Stream)
	}
	if spool.state.Gap.IsZero() {
		t.Fatal("expected gap marker after corrupt state.json recovery")
	}
}
