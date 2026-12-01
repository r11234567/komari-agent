package trafficwatch

import (
	"net/netip"
	"testing"
	"time"
)

func TestCombinedUsageWindow(t *testing.T) {
	e := newEngine("eth0", "", "ebpf", thresholds{Fast: usageLimit})
	now := time.Date(2026, 11, 30, 23, 52, 0, 0, time.UTC)
	expired := netip.MustParseAddr("192.0.2.1")
	source := netip.MustParseAddr("192.0.2.2")
	destination := netip.MustParseAddr("2001:db8::1")
	from := source
	next := func(rx, tx uint64) snapshot {
		s := sample{Start: now, End: now.Add(captureSlice), InterfaceTotals: &Traffic{rx, tx},
			RX: map[netip.Addr]uint64{from: rx}, TX: map[netip.Addr]uint64{destination: tx},
			FirstPacket: now.Add(time.Second), LastPacket: now.Add(29 * time.Second)}
		now = s.End
		if _, err := e.addManaged(observation{sample: s}); err != nil {
			t.Fatal(err)
		}
		return e.usage.observe(e.ring, e.iface, e.backend)
	}
	from = expired
	if got := next(100_000_000, 100_000_000); got.ID != "" {
		t.Fatal("below limit", got)
	}
	from = source
	for range 29 {
		if got := next(100_000_000, 100_000_000); got.ID != "" {
			t.Fatal("at or below limit", got)
		}
	}
	got := next(100_000_000, 100_000_001)
	if got.Reason != "usage_total_15m" || got.TriggerObserved != (Traffic{3_000_000_000, 3_000_000_001}) ||
		got.TriggerLimit != usageLimit || got.End.Sub(got.Start) != 15*time.Minute || got.Partial ||
		!got.Complete || got.PeerScope != peerBoth || len(got.Sources) != 1 || len(got.Destinations) != 1 ||
		got.Sources[0] != (peer{source, 3_000_000_000}) || got.Destinations[0] != (peer{destination, 3_000_000_001}) ||
		got.Other != (Traffic{}) || !got.FirstPacket.Equal(got.Start.Add(time.Second)) || !got.LastPacket.Equal(got.End.Add(-time.Second)) {
		t.Fatal(got)
	}
	for range 60 {
		if next(100_000_001, 100_000_001).ID != "" {
			t.Fatal("repeated while still above")
		}
	}
	if next(0, 0).ID != "" {
		t.Fatal("recovery notified")
	}
	if next(500_000_000, 0).ID != "" {
		t.Fatal("threshold chatter rearmed")
	}
	for range 30 {
		next(0, 0)
	}
	second := next(usageLimit+1, 0)
	if second.ID == "" || second.ID == got.ID {
		t.Fatal("did not rearm", second)
	}
	now = now.Add(16 * time.Minute)
	if got := next(0, usageLimit); got.ID != "" {
		t.Fatal("included expired bytes", got)
	}
	got = next(0, 1)
	if got.ID == "" || !got.Partial || got.End.Sub(got.Start) != 2*captureSlice || got.Observed != (Traffic{0, usageLimit + 1}) {
		t.Fatal("short coverage", got)
	}
}

func TestCombinedUsageIndependentOfSecurity(t *testing.T) {
	e := newEngine("edge", "", "ebpf", thresholds{Fast: 2_000_000_000})
	now := time.Now().UTC()
	o := observation{sample: sample{Start: now, End: now.Add(captureSlice), InterfaceTotals: &Traffic{RX: 9_000_000_000}},
		evidence: evidence{firewallDrops: 8_000_000_000}}
	security, err := e.addManaged(o)
	usage := e.usage.observe(e.ring, e.iface, e.backend)
	if err != nil || security.Reason != "ingress_firewall_drop" || usage.ID == "" || usage.PeerScope != peerBoth || usage.ID == security.ID {
		t.Fatalf("security=%+v usage=%+v err=%v", security, usage, err)
	}
}

func TestCombinedUsageWithIncompletePeerCapture(t *testing.T) {
	now := time.Now().Truncate(captureSlice)
	ip := netip.MustParseAddr("192.0.2.1")
	ring := []observation{
		{sample: sample{Start: now.Add(-2 * captureSlice), End: now.Add(-captureSlice),
			InterfaceTotals: &Traffic{RX: 2_000_000_000, TX: 10},
			RX:              map[netip.Addr]uint64{ip: 2_000_000_001}, TX: map[netip.Addr]uint64{ip: 10}}},
		{sample: sample{Start: now.Add(-captureSlice), End: now,
			InterfaceTotals: &Traffic{RX: 4_100_000_000}, PeerPartial: true}},
	}
	var w usageWindow
	got := w.observe(ring, "eth0", "ebpf")
	if got.ID == "" || !got.Complete || !got.Partial || got.Other != (Traffic{RX: 6_100_000_000}) ||
		len(got.Sources) != 0 || len(got.Destinations) != 1 || got.Destinations[0] != (peer{ip, 10}) ||
		!got.FirstPacket.IsZero() || !got.LastPacket.IsZero() {
		t.Fatal(got)
	}
}

func TestCombinedUsageRanksPeersAcrossSlices(t *testing.T) {
	now := time.Now().Truncate(captureSlice)
	rx := make(map[netip.Addr]uint64)
	for i := uint8(1); i <= topPeers+1; i++ {
		rx[netip.AddrFrom4([4]byte{192, 0, 2, i})] = 200_000_000
	}
	smallest := netip.MustParseAddr("192.0.2.1")
	last := netip.MustParseAddr("192.0.2.21")
	rx[smallest]--
	ring := []observation{
		{sample: sample{Start: now.Add(-2 * captureSlice), End: now.Add(-captureSlice), RX: rx}},
		{sample: sample{Start: now.Add(-captureSlice), End: now, RX: map[netip.Addr]uint64{last: 2_000_000_000}}},
	}
	var w usageWindow
	got := w.observe(ring, "eth0", "ebpf")
	if got.ID == "" || got.Observed.RX != 6_199_999_999 || len(got.Sources) != topPeers ||
		got.Sources[0] != (peer{last, 2_200_000_000}) || got.Other != (Traffic{RX: 199_999_999}) {
		t.Fatal(got)
	}
}
