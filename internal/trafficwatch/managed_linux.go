package trafficwatch

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
)

// Interface totals and peer evidence are intentionally independent. Peer
// capture can fail without suspending interface counters.
type managedSampler struct {
	cfg                  Config
	index                int
	peer                 *ebpfSampler
	workloads            *workloadsCollector
	drops                *dropCollector
	previous             Traffic
	tick                 time.Time
	first                time.Time
	offset               int64
	stats                map[time.Time]evidence
	addresses            []netip.Addr
	peerAddresses        []netip.Addr
	workloadAddressOK    bool
	workloadAddressSince time.Time
	peerIssue            string
	workloadIssue        string
	addrUpdates          chan netlink.AddrUpdate
	addrDone             chan struct{}
}

func startManagedSampler(cfg Config, peer *ebpfSampler) (*managedSampler, error) {
	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, err
	}
	ns, err := bootNanos()
	if err != nil {
		return nil, err
	}
	offset := time.Now().UnixNano() - ns
	if peer != nil {
		offset = peer.offset
	}
	started := time.Unix(0, ns+offset).UTC()
	// A mid-slice start cannot supply the beginning-of-slice interface counter.
	// Only use the next boundary to establish a baseline.
	first := started.Truncate(captureSlice).Add(captureSlice)
	m := &managedSampler{cfg: cfg, index: iface.Index, peer: peer, first: first, offset: offset, stats: make(map[time.Time]evidence), addresses: cfg.LocalAddresses, peerAddresses: cfg.LocalAddresses, workloadAddressOK: len(cfg.LocalAddresses) > 0}
	if _, err := m.readInterface(); err != nil {
		return nil, err
	}
	m.workloads, err = startWorkloads(iface.Index, offset, cfg.LocalAddresses)
	if err != nil {
		m.workloadIssue = collectorIssue(err, "workloads_unavailable")
		log.Printf("Traffic workload accounting unavailable: %+v", err)
	} else if m.workloads.compat {
		log.Printf("Traffic workload accounting uses interface address matching")
	}
	m.drops, err = startDropCollector(iface.Index, offset)
	if err != nil {
		log.Printf("Traffic firewall drop diagnostics unavailable: %v", err)
	}
	if peer != nil || m.workloads != nil && m.workloads.compat {
		m.addrUpdates = make(chan netlink.AddrUpdate, 16)
		m.addrDone = make(chan struct{})
		if err := netlink.AddrSubscribe(m.addrUpdates, m.addrDone); err != nil {
			close(m.addrDone)
			m.addrDone, m.addrUpdates = nil, nil
		}
	}
	return m, nil
}

func (m *managedSampler) captureTime() (time.Time, error) {
	ns, err := bootNanos()
	return time.Unix(0, ns+m.offset).UTC(), err
}

func (m *managedSampler) Name() string {
	if m.peer == nil {
		return "interface_counters"
	}
	return m.peer.Name()
}

func (m *managedSampler) observationScope() string { return "interface_counters" }
func (m *managedSampler) Close() {
	if m.addrDone != nil {
		close(m.addrDone)
	}
	if m.drops != nil {
		m.drops.Close()
	}
	if m.peer != nil {
		m.peer.Close()
	}
	if m.workloads != nil {
		m.workloads.Close()
	}
}

func (m *managedSampler) readInterface() (Traffic, error) {
	dev, err := netlink.LinkByIndex(m.index)
	if err != nil {
		return Traffic{}, err
	}
	a := dev.Attrs()
	if a.Name != m.cfg.Interface || a.Statistics == nil {
		return Traffic{}, errors.New("interface counters unavailable")
	}
	return Traffic{RX: a.Statistics.RxBytes, TX: a.Statistics.TxBytes}, nil
}

func (m *managedSampler) Next() ([]sample, error) {
	now, err := m.captureTime()
	if err != nil {
		return nil, err
	}
	end := now.Add(-sealDelay).Truncate(captureSlice)
	if end.Before(m.first) {
		return nil, nil
	}
	refresh := end.After(m.tick)
	if m.addrUpdates != nil {
		for range min(len(m.addrUpdates), cap(m.addrUpdates)) {
			update, ok := <-m.addrUpdates
			if !ok {
				m.addrUpdates = nil
				break
			}
			refresh = refresh || update.LinkIndex == m.index
		}
	}
	if refresh && (m.peer != nil || m.workloads != nil && m.workloads.compat) {
		m.refreshAddresses(now)
	}
	if !end.After(m.tick) {
		return nil, nil
	}
	observed, err := m.readInterface()
	if err != nil {
		m.tick = time.Time{}
		return nil, err
	}
	from, prior := m.tick, m.previous
	m.tick, m.previous = end, observed
	var peers []sample
	var peerErr error
	if m.peer != nil {
		peers, peerErr = m.peer.Next()
	}
	if from.IsZero() || end.Sub(from) != captureSlice || observed.RX < prior.RX || observed.TX < prior.TX {
		if m.workloads != nil {
			_, _, _ = m.workloads.read(end.Add(-captureSlice))
		}
		if from.IsZero() {
			return nil, peerErr
		}
		return nil, errors.Join(peerErr, errors.New("interface counter discontinuity"))
	}
	t := Traffic{RX: observed.RX - prior.RX, TX: observed.TX - prior.TX}
	frame := sample{Start: from, End: end}
	peerFrame := false
	for _, f := range peers {
		if f.Start.Equal(from) && f.End.Equal(end) {
			frame = f
			peerFrame = !f.Partial
			break
		}
	}
	frame.InterfaceTotals = &t
	frame.PeerPartial = frame.PeerPartial || !peerFrame || peerErr != nil
	frame.Partial = false // the independent interface counters covered the interval
	data := evidence{workloadState: "unavailable"}
	data.programs.State = "unavailable"
	data.exchanges = exchangeSummary{TCP: "unavailable", Unix: "unavailable"}
	data.containers.State = "unavailable"
	for _, issue := range []string{m.peerIssue, m.workloadIssue} {
		if issue != "" {
			data.collectorIssues = append(data.collectorIssues, issue)
		}
	}
	if m.drops != nil {
		dropped, err := m.drops.read(from)
		if err == nil {
			data.firewallDrops = dropped
			data.dropAvailable = true
		}
	}
	if m.workloads != nil {
		var lost uint64
		data.workloads, data.workloadState, lost = m.workloads.read(from)
		data.programs = m.workloads.readPrograms(from, data.workloads)
		data.workloads = addWorkloadCounts(nil, data.workloads)
		data.exchanges = m.workloads.readExchanges(from)
		if m.workloads.paths != nil {
			data.containers = m.workloads.paths.read(from, m.workloads)
		}
		data.workloadCompat = m.workloads.compat
		if m.workloads.compat && (!m.workloadAddressOK || from.Before(m.workloadAddressSince)) {
			data.workloadState = "partial"
			data.workloadAddressGap = true
		}
		if lost > 0 {
			data.workloadOverflow = true
			log.Printf("Traffic workload map missed %d packets in slice %s", lost, from.Format(time.RFC3339))
		}
	}
	// Address matching can undercount DNAT and cross-device delivery. Use it
	// to explain observed traffic, never to prove delivery was missing.
	if data.workloadState == "healthy" && !data.workloadCompat && !m.cfg.SplitRoute {
		data.localDelivery = m.forwardingDisabled()
	}
	m.stats[from] = data
	return []sample{frame}, peerErr
}

func (m *managedSampler) refreshAddresses(now time.Time) {
	iface, err := net.InterfaceByIndex(m.index)
	if err != nil {
		m.workloadAddressOK = false
		return
	}
	addresses, err := readInterfaceAddresses(iface)
	if err != nil {
		m.workloadAddressOK = false
		return
	}
	if m.workloads != nil && m.workloads.compat {
		changed := !slices.Equal(addresses, m.addresses)
		valid := true
		if changed {
			if err := m.workloads.setAddresses(addresses); err != nil {
				valid = false
				log.Printf("Traffic workload address update unavailable: %v", err)
			} else {
				m.addresses = addresses
			}
		}
		if valid && (changed || !m.workloadAddressOK) {
			m.workloadAddressSince = now.Truncate(captureSlice).Add(captureSlice)
		}
		m.workloadAddressOK = valid && len(addresses) > 0
	}
	if m.peer != nil && !slices.Equal(addresses, m.peerAddresses) {
		if err := m.peer.setAddresses(addresses); err != nil {
			log.Printf("Traffic peer address update unavailable: %v", err)
		} else {
			m.peerAddresses = addresses
		}
	}
}

// Only label a gap as suspected nondelivery if we can rule out ordinary
// kernel forwarding and L2 bridging. Missing kernel settings are inconclusive.
func (m *managedSampler) forwardingDisabled() bool {
	paths := []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding",
		"ipv4/conf/" + m.cfg.Interface + "/forwarding", "ipv6/conf/" + m.cfg.Interface + "/forwarding"}
	for _, path := range paths {
		body, err := os.ReadFile(filepath.Join("/proc/sys/net", path))
		if err != nil || strings.TrimSpace(string(body)) != "0" {
			return false
		}
	}
	links, err := netlink.LinkList()
	if err != nil {
		return false
	}
	for _, dev := range links {
		if dev.Type() == "bridge" || (dev.Attrs().Index == m.index && dev.Attrs().MasterIndex != 0) {
			return false
		}
	}
	return true
}

func (m *managedSampler) takeEvidence(start time.Time) evidence {
	data := m.stats[start]
	delete(m.stats, start)
	return data
}

func (m *managedSampler) String() string { return fmt.Sprintf("%s on %s", m.Name(), m.cfg.Interface) }
