package trafficwatch

import (
	"math"
	"math/bits"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

const usageInterval = 15 * time.Minute
const usageLimit uint64 = 6_000_000_000

type usageWindow struct {
	above bool
}

// The engine already keeps the sealed observations in memory for the security
// detector. Only aggregate their addresses when a usage event actually fires.
func (w *usageWindow) observe(ring []observation, iface, backend string) snapshot {
	end := ring[len(ring)-1].End
	from := end.Add(-usageInterval)
	for len(ring) > 0 && ring[0].Start.Before(from) {
		ring = ring[1:]
	}
	if len(ring) <= 1 {
		w.above = false
	}
	var count Traffic
	prev := from
	partial := false
	for _, s := range ring {
		t := s.totals()
		count.RX += min(t.RX, math.MaxUint64-count.RX)
		count.TX += min(t.TX, math.MaxUint64-count.TX)
		partial = partial || !s.Start.Equal(prev) || s.Partial ||
			(s.InterfaceTotals == nil && (s.InvalidIP != 0 || s.Unknown != 0 && !s.UnknownIncluded))
		prev = s.End
	}
	total, overflow := bits.Add64(count.RX, count.TX, 0)
	above := overflow != 0 || total > usageLimit
	trigger := above && !w.above
	// A single near-threshold sample must not rearm a sustained episode.
	if above {
		w.above = true
	} else if total <= usageLimit*9/10 {
		w.above = false
	}
	if !trigger || overflow != 0 {
		return snapshot{}
	}
	start := ring[0].Start
	event := snapshot{ID: uuid.NewString(), Reason: "usage_total_15m", Interface: iface, Sampler: backend,
		Start: start, TriggerStart: start, End: end, TriggeredAt: end, ExpiresAt: end.Add(snapshotTTL),
		Observed: count, TriggerObserved: count, TriggerLimit: usageLimit, Complete: true, Partial: partial, PeerScope: peerBoth}
	rx, tx := make(map[netip.Addr]uint64), make(map[netip.Addr]uint64)
	var namedRX, namedTX uint64
	for _, s := range ring {
		t := s.totals()
		rxPeers := addUsagePeers(rx, s.RX, t.RX)
		txPeers := addUsagePeers(tx, s.TX, t.TX)
		namedRX += rxPeers
		namedTX += txPeers
		event.Partial = event.Partial || s.PeerPartial || rxPeers != t.RX || txPeers != t.TX
		if rxPeers == 0 && txPeers == 0 || s.FirstPacket.IsZero() || s.LastPacket.Before(s.FirstPacket) {
			continue
		}
		event.SpansSlices = event.SpansSlices || s.FirstPacket.Before(s.Start) || s.LastPacket.After(s.End)
		// Flow-based samplers can report times from outside this observation.
		// Do not present those as packet times inside the trigger window.
		if s.FirstPacket.Before(start) || s.LastPacket.After(end) {
			continue
		}
		if event.FirstPacket.IsZero() || s.FirstPacket.Before(event.FirstPacket) {
			event.FirstPacket = s.FirstPacket
		}
		if s.LastPacket.After(event.LastPacket) {
			event.LastPacket = s.LastPacket
		}
	}
	var tail Traffic
	event.Sources, tail.RX = rankPeers(rx)
	event.Destinations, tail.TX = rankPeers(tx)
	event.Other = Traffic{RX: count.RX - namedRX + tail.RX, TX: count.TX - namedTX + tail.TX}
	return event
}

// The managed sampler provides independent interface totals. If the named
// peers exceed that direction's counter for a slice, keep its bytes in Other
// rather than scaling addresses or dropping the alert.
func addUsagePeers(dst, src map[netip.Addr]uint64, observed uint64) uint64 {
	left := observed
	for _, count := range src {
		if count > left {
			return 0
		}
		left -= count
	}
	for addr, count := range src {
		if count != 0 {
			dst[addr] += count
		}
	}
	return observed - left
}
