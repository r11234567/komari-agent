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
	socketRX      uint64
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
		if s.reliable && s.localDelivery && s.socketRX <= rx/4 {
			return "ingress_delivery_suspected", peerIngress
		}
		return "ingress_unexplained", peerIngress
	}
	if tx >= limit && rx <= tx/4 {
		return "egress_unexplained", peerEgress
	}
	if !s.reliable || s.matched.RX < rx/2 || s.matched.TX < tx/2 {
		if rx < limit {
			return "egress_unexplained", peerEgress
		}
		if tx < limit {
			return "ingress_unexplained", peerIngress
		}
		return "bidirectional_unexplained", peerBoth
	}
	return "usage_high", peerNone
}

func (s managedSignal) normalBidirectional() bool {
	rx, tx := s.observed.RX, s.observed.TX
	return s.reliable && rx != 0 && tx != 0 && min(rx, tx) >= max(rx, tx)/2 &&
		s.matched.RX >= rx/2 && s.matched.TX >= tx/2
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
		// counterparties into an earlier incident.
		continuing := observationSignal([]observation{o})
		_, scope := continuing.decide(max(e.limits.Fast/4, 1))
		e.active.addManaged(o, scope)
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
	limit := e.limits.Fast
	if scope == peerNone && e.managedUsageLimit > limit {
		limit = e.managedUsageLimit
		reason, scope = signal.decide(limit)
	}
	if reason == "" || (scope == peerNone && o.End.Before(e.usageCooldown)) ||
		(scope != peerNone && o.End.Before(e.cooldownUntil)) {
		return snapshot{}, nil
	}
	usePeers := scope != peerNone
	e.active = &incident{
		snapshot: snapshot{ID: uuid.NewString(), Reason: reason, Interface: e.iface, Sampler: e.backend,
			TriggeredAt: o.End, PeerScope: scope, TriggerStart: recent[0].Start, TriggerObserved: signal.observed,
			TriggerLimit: limit},
		until: o.End.Add(followWindow), rx: make(map[netip.Addr]uint64), tx: make(map[netip.Addr]uint64),
	}
	for _, item := range recent {
		segment := observationSignal([]observation{item})
		_, itemScope := segment.decide(1)
		e.active.addManaged(item, itemScope)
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
			s.socketRX += data.RX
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
	o.RX, o.RXOverflow = admittedPeers(o.RX, t.RX, (i.PeerScope == peerIngress || i.PeerScope == peerBoth), (admitted == peerIngress || admitted == peerBoth))
	o.TX, o.TXOverflow = admittedPeers(o.TX, t.TX, (i.PeerScope == peerEgress || i.PeerScope == peerBoth), (admitted == peerEgress || admitted == peerBoth))
	// Accounting-only events never contain peer detail, even overflow.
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
