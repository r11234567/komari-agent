package trafficwatch

import (
	"net/netip"
	"time"

	"github.com/google/uuid"
)

// Separate from the legacy manual rule. In particular, missing attribution is
// never treated as proof of an attack or used to subtract socket from NIC bytes.
const (
	peerNone    uint8 = 1
	peerIngress uint8 = 2
	peerEgress  uint8 = 3
	peerBoth    uint8 = 4
)

type managedSignal struct {
	observed      Traffic
	matched       Traffic // balanced workloads, not billable attribution
	socket        Traffic
	reliable      bool
	drops         bool
	localDelivery bool
}

func (s managedSignal) decide(limit uint64) (string, uint8) {
	rx, tx := s.observed.RX, s.observed.TX
	if max(rx, tx) < limit {
		return "", 0
	}
	if s.drops && rx >= limit {
		return "ingress_firewall_drop", peerIngress
	}
	if s.normalBidirectional() {
		return "usage_high", peerNone
	}
	if rx >= limit && tx <= rx/4 {
		if s.reliable && s.socket.RX >= rx/4 {
			return "usage_high", peerNone
		}
		if s.reliable && s.localDelivery && s.socket.RX < rx/4 {
			return "ingress_delivery_suspected", peerIngress
		}
		if rx/4 >= limit && tx <= rx/16 {
			return "ingress_unexplained", peerIngress
		}
	}
	if tx >= limit && rx <= tx/4 {
		if s.reliable && s.socket.TX >= tx/4 {
			return "usage_high", peerNone
		}
		if tx/4 >= limit && rx <= tx/16 {
			return "egress_unexplained", peerEgress
		}
	}
	// Missing attribution or a split route cannot establish an incident.
	return "usage_high", peerNone
}

func (s managedSignal) normalBidirectional() bool {
	rx, tx := s.observed.RX, s.observed.TX
	return s.reliable && rx != 0 && tx != 0 && min(rx, tx) >= max(rx, tx)/2 &&
		s.matched.RX >= rx/2 && s.matched.TX >= tx/2
}

func (s managedSignal) explainedSlice() bool {
	if s.drops {
		return false
	}
	rx, tx := s.observed.RX, s.observed.TX
	return s.normalBidirectional() ||
		s.reliable && (rx > 0 && tx <= rx/4 && s.socket.RX >= rx/4 ||
			tx > 0 && rx <= tx/4 && s.socket.TX >= tx/4)
}

// Use the window's byte threshold once. A slow burst can cross it through
// several smaller slices; each retained slice must still support the same
// direction and reason without borrowing evidence from its neighbors.
func (s managedSignal) supports(reason string) bool {
	rx, tx := s.observed.RX, s.observed.TX
	switch reason {
	case "ingress_firewall_drop":
		return rx > 0 && s.drops
	case "ingress_delivery_suspected":
		return rx > 0 && tx <= rx/4 && s.reliable && s.localDelivery && s.socket.RX < rx/4
	case "ingress_unexplained":
		return rx > 0 && tx <= rx/16 && !s.explainedSlice()
	case "egress_unexplained":
		return tx > 0 && rx <= tx/16 && !s.explainedSlice()
	default:
		return false
	}
}

func (i *incident) addManagedSlice(o observation) {
	var admitted uint8
	if observationSignal([]observation{o}).supports(i.Reason) {
		admitted = i.PeerScope
	}
	i.addManaged(o, admitted)
}

func (e *engine) addManaged(o observation) (snapshot, error) {
	if err := validateSample(o.sample, e.last); err != nil {
		return snapshot{}, err
	}
	e.last = o.End
	e.ring = append(e.ring, o)
	for !e.ring[0].End.After(o.End.Add(-evidenceWindow)) {
		e.ring[0] = observation{}
		e.ring = e.ring[1:]
	}
	if e.active != nil && !o.End.After(e.active.until) {
		// A subsequent, healthy bidirectional slice must not leak normal
		// counterparties into an earlier incident. The follow-up also needs
		// to be large enough on its own, unlike the slices in the trigger.
		var admitted uint8
		signal := observationSignal([]observation{o})
		if reason, scope := signal.decide(max(e.limits.Fast/4, 1)); reason == e.active.Reason {
			admitted = scope
		}
		e.active.addManaged(o, admitted)
		return e.active.record(), nil
	}
	e.active = nil
	from := o.End.Add(-2 * time.Minute)
	var recent []observation
	for _, item := range e.ring {
		if !item.Start.Before(from) {
			recent = append(recent, item)
		}
	}
	signal := observationSignal(recent)
	reason, scope := signal.decide(e.limits.Fast)
	trigger := recent
	// A normal adjacent slice can mask direction imbalance in the full
	// window. Check the remaining slices separately, without changing the
	// amount used for a usage reminder.
	if scope == peerNone {
		var suspect []observation
		for _, item := range recent {
			if !observationSignal([]observation{item}).explainedSlice() {
				suspect = append(suspect, item)
			}
		}
		if len(suspect) > 0 && len(suspect) < len(recent) {
			candidate := observationSignal(suspect)
			if next, peer := candidate.decide(e.limits.Fast); peer != 0 && peer != peerNone {
				reason, scope, signal, trigger = next, peer, candidate, suspect
			}
		}
	}
	limit := e.limits.Fast
	if scope == peerNone {
		limit = max(limit, e.managedUsageLimit)
		if max(signal.observed.RX, signal.observed.TX) < limit {
			return snapshot{}, nil
		}
	}
	if reason == "" || (scope == peerNone && o.End.Before(e.usageCooldown)) ||
		(scope != peerNone && o.End.Before(e.cooldownUntil)) {
		return snapshot{}, nil
	}
	if reason == "ingress_unexplained" || reason == "egress_unexplained" {
		limit *= 4
	}
	usePeers := scope != peerNone
	e.active = &incident{
		snapshot: snapshot{ID: uuid.NewString(), Reason: reason, Interface: e.iface, Sampler: e.backend,
			TriggeredAt: o.End, PeerScope: scope, TriggerStart: trigger[0].Start, TriggerObserved: signal.observed,
			TriggerLimit: limit},
		until: o.End.Add(followWindow), rx: make(map[netip.Addr]uint64), tx: make(map[netip.Addr]uint64),
	}
	for _, item := range recent {
		e.active.addManagedSlice(item)
	}
	if !usePeers {
		e.active.Complete = true
		event := e.active.record()
		e.active = nil
		// A usage reminder must not suppress a later incident in the other class.
		e.usageCooldown = o.End.Add(evidenceWindow)
		return event, nil
	}
	e.cooldownUntil = o.End.Add(evidenceWindow)
	return e.active.record(), nil
}

func observationSignal(recent []observation) managedSignal {
	s := managedSignal{reliable: true, localDelivery: true}
	totals := make(map[string]Traffic)
	var dropBytes uint64
	for i, item := range recent {
		s.observed = s.observed.add(item.totals())
		s.reliable = s.reliable && item.workloadState == "healthy" && !item.Partial &&
			(i == 0 || recent[i-1].End.Equal(item.Start))
		dropBytes += item.firewallDrops
		s.localDelivery = s.localDelivery && item.localDelivery
		for name, data := range item.workloads {
			s.socket = s.socket.add(data)
			totals[name] = totals[name].add(data)
		}
	}
	s.drops = dropBytes > 0 && dropBytes >= s.observed.RX/4
	for name, group := range totals {
		if name != "other-workloads" && min(group.RX, group.TX) > 0 && min(group.RX, group.TX) >= max(group.RX, group.TX)/2 {
			s.matched = s.matched.add(group)
		}
	}
	return s
}

// Filter before retaining anything. "Other" includes bytes for which no
// address is available (overflow, narrower peer sampler, or suppressed slice).
func (i *incident) addManaged(o observation, admitted uint8) {
	if i.PeerScope == peerNone || admitted == peerNone || admitted == 0 {
		o.FirstPacket, o.LastPacket = time.Time{}, time.Time{}
	}
	t := o.totals()
	o.InterfaceTotals = &t
	if i.PeerScope == peerNone {
		// Missing peer evidence cannot make a usage-only event partial.
		o.PeerPartial, o.Unknown, o.InvalidIP = false, 0, 0
	}
	o.RX, o.RXOverflow = admittedPeers(o.RX, t.RX, (i.PeerScope == peerIngress || i.PeerScope == peerBoth), (admitted == peerIngress || admitted == peerBoth))
	o.TX, o.TXOverflow = admittedPeers(o.TX, t.TX, (i.PeerScope == peerEgress || i.PeerScope == peerBoth), (admitted == peerEgress || admitted == peerBoth))
	i.add(o)
}

func admittedPeers(peers map[netip.Addr]uint64, observed uint64, scoped, admitted bool) (map[netip.Addr]uint64, uint64) {
	if !scoped {
		return nil, 0
	}
	if !admitted || total(peers) > observed {
		return nil, observed
	}
	return peers, observed - total(peers)
}
