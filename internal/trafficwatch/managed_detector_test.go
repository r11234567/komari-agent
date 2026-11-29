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
