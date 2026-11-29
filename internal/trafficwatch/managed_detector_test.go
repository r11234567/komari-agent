package trafficwatch

import (
	"net/netip"
	"testing"
	"time"
)

func TestManagedTrafficPeerRetentionBoundary(t *testing.T) {
	client := netip.MustParseAddr("192.0.2.11")
	flood := netip.MustParseAddr("198.51.100.22")
	start := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	e := newEngine("edge0", "", "classic_tc", thresholds{Fast: 1_000})
	add := func(rx, tx uint64, peer netip.Addr, state string, workload Traffic, drops uint64) snapshot {
		t.Helper()
		o := observation{sample: sample{Start: start, End: start.Add(captureSlice),
			InterfaceTotals: &Traffic{RX: rx, TX: tx}, RX: map[netip.Addr]uint64{peer: rx}, TX: map[netip.Addr]uint64{peer: tx}},
			evidence: evidence{workloadState: state, workloads: map[string]Traffic{"gateway.service": workload}, firewallDrops: drops}}
		start = o.End
		got, err := e.addManaged(o)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	usage := add(8000, 7900, client, "healthy", Traffic{7600, 7300}, 0)
	if usage.Reason != "usage_high" || usage.PeerScope != peerNone || !usage.Complete ||
		len(usage.Sources)+len(usage.Destinations) != 0 || usage.Other != (Traffic{}) || usage.Observed.RX != 8000 {
		t.Fatalf("usage event leaked peers or counts: %+v", usage)
	}
	got := add(40000, 0, flood, "unavailable", Traffic{}, 0)
	if got.Reason != "ingress_unexplained" || got.PeerScope != peerIngress ||
		len(got.Sources) != 1 || got.Sources[0].Address != flood || len(got.Destinations) != 0 {
		t.Fatalf("missed flood or retained unrelated peer: %+v", got)
	}
	continued := add(8000, 7900, client, "healthy", Traffic{7600, 7300}, 0)
	if continued.ID != got.ID || len(continued.Sources) != 1 || continued.Sources[0] != got.Sources[0] {
		t.Fatalf("following normal traffic leaked into the incident: %+v", continued)
	}
	if continued.Observed.RX != 56000 || continued.Other.RX != 16000 {
		t.Fatalf("filtered peer evidence lost observed totals: %+v", continued)
	}
}

func TestManagedFallbackDoesNotRequireDropCounters(t *testing.T) {
	got, scope := (managedSignal{observed: Traffic{RX: 50_000_000_000}, reliable: true}).decide(2_000_000_000)
	if got != "ingress_unexplained" || scope != peerIngress {
		t.Fatalf("%s %d", got, scope)
	}
	got, scope = (managedSignal{observed: Traffic{RX: 50_000_000_000}, reliable: true, drops: true}).decide(2_000_000_000)
	if got != "ingress_firewall_drop" || scope != peerIngress {
		t.Fatalf("%s %d", got, scope)
	}
}

func TestManagedNormalDownloadsAndPartialRoutesDoNotRetainPeers(t *testing.T) {
	base := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	peer := netip.MustParseAddr("192.0.2.123")
	for _, tc := range []struct {
		name     string
		total    Traffic
		workload Traffic
		state    string
	}{
		{"download", Traffic{22000, 100}, Traffic{19000, 100}, "healthy"},
		{"upload", Traffic{100, 22000}, Traffic{100, 19000}, "healthy"},
		{"split route with useful accounting", Traffic{20000, 18000}, Traffic{17000, 16000}, "healthy"},
		{"limited accounting alone", Traffic{6000, 1000}, Traffic{}, "partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine("edge0", "", "classic_tc", thresholds{Fast: 1000})
			e.managedUsageLimit = 5000
			o := observation{sample: sample{Start: base, End: base.Add(captureSlice),
				InterfaceTotals: &tc.total, RX: map[netip.Addr]uint64{peer: tc.total.RX}, TX: map[netip.Addr]uint64{peer: tc.total.TX},
				FirstPacket: base, LastPacket: base.Add(time.Second)},
				evidence: evidence{workloadState: tc.state, workloads: map[string]Traffic{"job.service": tc.workload}}}
			got, err := e.addManaged(o)
			if err != nil || got.Reason != "usage_high" || got.PeerScope != peerNone || got.TriggerLimit != 5000 ||
				len(got.Sources)+len(got.Destinations) != 0 || !got.FirstPacket.IsZero() || !got.LastPacket.IsZero() {
				t.Fatalf("usage event retained evidence: %+v, %v", got, err)
			}
		})
	}
}

func TestManagedDeliverySignalAccumulatesAcrossSlices(t *testing.T) {
	start := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	e := newEngine("edge0", "", "classic_tc", thresholds{Fast: 1000})
	e.managedUsageLimit = 5000
	source := netip.MustParseAddr("198.51.100.1")
	for i, received := range []uint64{120, 130, 360, 390} {
		totals := Traffic{RX: received}
		o := observation{sample: sample{Start: start, End: start.Add(captureSlice),
			InterfaceTotals: &totals, RX: map[netip.Addr]uint64{source: received}},
			evidence: evidence{workloadState: "healthy", localDelivery: true}}
		start = o.End
		got, err := e.addManaged(o)
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 && got.ID != "" {
			t.Fatalf("premature event: %+v", got)
		}
		if i == 3 && (got.Reason != "ingress_delivery_suspected" || got.PeerScope != peerIngress || len(got.Sources) != 1 || got.Sources[0].Bytes != 1000 || got.Partial) {
			t.Fatalf("missing delivery event: %+v", got)
		}
	}
}
