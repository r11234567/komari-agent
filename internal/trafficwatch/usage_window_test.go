package trafficwatch

import (
	"net/netip"
	"testing"
	"time"
)

func TestCombinedUsageWindow(t *testing.T) {
	var w usageWindow
	now := time.Date(2026, 11, 30, 23, 52, 0, 0, time.UTC)
	peer := netip.MustParseAddr("192.0.2.1")
	next := func(rx, tx uint64) snapshot {
		s := sample{Start: now, End: now.Add(captureSlice), InterfaceTotals: &Traffic{rx, tx},
			RX: map[netip.Addr]uint64{peer: rx}, FirstPacket: now, LastPacket: now}
		now = s.End
		return w.observe(s, "eth0", "ebpf")
	}
	for range 30 {
		if got := next(100_000_000, 100_000_000); got.ID != "" {
			t.Fatal("at or below limit", got)
		}
	}
	got := next(100_000_000, 100_000_001)
	if got.Reason != "usage_total_15m" || got.TriggerObserved != (Traffic{3_000_000_000, 3_000_000_001}) ||
		got.TriggerLimit != usageLimit || got.End.Sub(got.Start) != 15*time.Minute || got.Partial ||
		!got.Complete || got.PeerScope != peerNone || len(got.Sources)+len(got.Destinations) != 0 || !got.FirstPacket.IsZero() {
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
	usage := e.usage.observe(o.sample, e.iface, e.backend)
	if err != nil || security.Reason != "ingress_firewall_drop" || usage.ID == "" || usage.PeerScope != peerNone || usage.ID == security.ID {
		t.Fatalf("security=%+v usage=%+v err=%v", security, usage, err)
	}
}
