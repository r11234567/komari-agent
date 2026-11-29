package trafficwatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Bootstrap from the committed archive. No extra writes are needed and legacy
// address-based counters never train the interface baseline.
func (p *processor) loadManagedHistory(now time.Time) {
	p.historyHour = now.Truncate(time.Hour)
	files, err := os.ReadDir(p.cfg.StateDir)
	if err != nil {
		return
	}
	var normal []uint64
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() || !strings.HasSuffix(name, ".json") ||
			(!strings.HasPrefix(name, "segment-") && !strings.HasPrefix(name, "hour-")) {
			continue
		}
		body, err := readBoundedFile(filepath.Join(p.cfg.StateDir, name), maxSnapshotBytes)
		var h hourSummary
		if err != nil || json.Unmarshal(body, &h) != nil || h.Hour.Before(p.historyHour.AddDate(0, 0, -baselineDays)) ||
			h.Through.After(h.Hour.Add(time.Hour)) || h.Through.After(now.Add(time.Minute)) {
			continue
		}
		if h.Through.After(p.acceptAfter) {
			p.acceptAfter = h.Through
		}
		if h.Segment != "" && !h.Partial && h.Coverage != nil && h.Coverage.Interface == p.cfg.Interface &&
			h.Coverage.Scope == "interface_counters" && h.Coverage.CoveredSeconds == 3600 &&
			h.Through.Equal(h.Hour.Add(time.Hour)) && !h.Through.After(p.historyHour) {
			normal = append(normal, max(h.Observed.RX, h.Observed.TX)/30)
		}
	}
	// A new node has no normal-use baseline. Use the sustained floor for
	// informational reminders while leaving security trigger limits alone.
	floor := p.engine.limits.Fast
	coldFloor := max(floor, p.engine.limits.Slow)
	p.engine.managedUsageLimit = coldFloor
	if len(normal) >= 12 {
		slices.Sort(normal)
		p.engine.managedUsageLimit = max(coldFloor, 4*min(normal[len(normal)/2], 2*floor))
	}
}
