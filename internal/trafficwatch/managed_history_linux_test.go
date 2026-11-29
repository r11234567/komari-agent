package trafficwatch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedHistoryRestoresUsageBaselineAndHandoffBoundary(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 10, 0, 0, time.UTC)
	dir := t.TempDir()
	write := func(name string, row hourSummary) {
		t.Helper()
		data, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for n := 1; n <= 12; n++ {
		hour := now.Truncate(time.Hour).Add(-time.Duration(n) * time.Hour)
		write(fmt.Sprintf("segment-%d.json", n), hourSummary{Hour: hour, Through: hour.Add(time.Hour),
			Segment: "segment", Observed: Traffic{RX: 60_000},
			Coverage: &hourCoverage{Scope: "interface_counters", Interface: "eth0", CoveredSeconds: 3600}})
	}
	write("hour-old.json", hourSummary{Hour: now.Truncate(time.Hour), Through: now.Add(-time.Minute), Observed: Traffic{RX: 1 << 40}})
	p := &processor{cfg: Config{StateDir: dir, Interface: "eth0"}, engine: newEngine("eth0", "", "ebpf", thresholds{Fast: 1000})}
	p.loadManagedHistory(now)
	if p.engine.managedUsageLimit != 8000 || p.engine.limits.Fast != 1000 || !p.acceptAfter.Equal(now.Add(-time.Minute)) {
		t.Fatalf("baseline=%d severe=%d cutoff=%s", p.engine.managedUsageLimit, p.engine.limits.Fast, p.acceptAfter)
	}
}
