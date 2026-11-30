package trafficwatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Recover the latest committed boundary so restarted collectors do not replay old slices.
func (p *processor) loadManagedHistory(now time.Time) {
	p.historyHour = now.Truncate(time.Hour)
	files, err := os.ReadDir(p.cfg.StateDir)
	if err != nil {
		return
	}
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
	}
}
