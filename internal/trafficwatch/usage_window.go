package trafficwatch

import (
	"math"
	"time"

	"github.com/google/uuid"
)

const usageInterval = 15 * time.Minute
const usageLimit uint64 = 6_000_000_000

type usageSlice struct {
	start, end time.Time
	count      Traffic
	partial    bool
}

// Retain only observed byte counts; peers and socket counters never enter this rule.
type usageWindow struct {
	slices []usageSlice
	above  bool
}

func (w *usageWindow) observe(s sample, iface, backend string) snapshot {
	from := s.End.Add(-usageInterval)
	for len(w.slices) > 0 && w.slices[0].start.Before(from) {
		w.slices = w.slices[1:]
	}
	if len(w.slices) == 0 {
		w.above = false
	}
	w.slices = append(w.slices, usageSlice{s.Start, s.End, s.totals(), s.Partial || (s.InterfaceTotals == nil && (s.InvalidIP != 0 || s.Unknown != 0 && !s.UnknownIncluded))})
	var count Traffic
	prev := from
	partial := false
	for _, slice := range w.slices {
		count.RX += min(slice.count.RX, math.MaxUint64-count.RX)
		count.TX += min(slice.count.TX, math.MaxUint64-count.TX)
		partial = partial || slice.partial || !slice.start.Equal(prev)
		prev = slice.end
	}
	above := count.RX > usageLimit || count.TX > usageLimit-count.RX
	trigger := above && !w.above
	// A single near-threshold sample must not rearm a sustained episode.
	if above {
		w.above = true
	} else if count.RX <= usageLimit*9/10 && count.TX <= usageLimit*9/10-count.RX {
		w.above = false
	}
	if !trigger {
		return snapshot{}
	}
	return snapshot{ID: uuid.NewString(), Reason: "usage_total_15m", Interface: iface, Sampler: backend,
		Start: w.slices[0].start, TriggerStart: w.slices[0].start, End: s.End, TriggeredAt: s.End, ExpiresAt: s.End.Add(snapshotTTL),
		Observed: count, TriggerObserved: count, TriggerLimit: usageLimit, Complete: true, Partial: partial, PeerScope: peerNone}
}
