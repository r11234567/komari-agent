package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"syscall"
	"time"
)

//go:embed ebpf/exchanges_bpfel.o
var exchangesLE []byte

//go:embed ebpf/exchanges_bpfeb.o
var exchangesBE []byte

func openExchange(transport string, offset uint64) (*programCollector, error) {
	obj := exchangesLE
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		obj = exchangesBE
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return nil, err
	}
	for name := range spec.Programs {
		if (transport == "unix") != (name == "unix_write" || name == "unix_reader") {
			delete(spec.Programs, name)
		}
	}
	if transport == "unix" {
		delete(spec.Maps, "tcp_endpoints")
	} else {
		delete(spec.Maps, "unix_bytes")
	}
	var ns syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/net", &ns); err != nil {
		return nil, err
	}
	col, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	p := &programCollector{col: col}
	cfg := struct {
		Offset  uint64
		NS, Pad uint32
	}{offset, uint32(ns.Ino), 0}
	if err := col.Maps["edge_config"].Put(uint32(0), cfg); err != nil {
		p.Close()
		return nil, err
	}
	for name, prog := range col.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		p.links = append(p.links, l)
	}
	return p, nil
}

type localEndpoint struct {
	IP        [16]byte
	Port, Pad uint16
}
type tcpSide struct {
	Slice, Group, Cookie uint64
	Local, Remote        localEndpoint
}
type edgeID struct{ Slice, From, To, Group uint64 }

func drainEdgeMap[K comparable](m *ebpf.Map, slice uint64, stamp func(K) uint64, visit func(K, uint64)) bool {
	var k K
	var n uint64
	var used []K
	it := m.Iterate()
	for it.Next(&k, &n) {
		at := stamp(k)
		if at > slice {
			continue
		}
		used = append(used, k)
		if at == slice {
			visit(k, n)
		}
	}
	ok := it.Err() == nil
	for _, k := range used {
		if m.Delete(k) != nil {
			ok = false
		}
	}
	return ok
}
func edgeMapComplete(p *programCollector, slice uint64) bool {
	var rows []struct{ Slice, N uint64 }
	if err := p.col.Maps["edge_lost"].Lookup(uint32(slice%32), &rows); err != nil {
		return false
	}
	for _, r := range rows {
		if r.Slice == slice && r.N > 0 {
			return false
		}
	}
	return true
}
func (w *workloadsCollector) readExchanges(at time.Time) exchangeSummary {
	slice := uint64(at.UnixNano() / int64(captureSlice))
	s := exchangeSummary{TCP: "unavailable", Unix: "unavailable"}
	if w == nil {
		return s
	}
	counts := map[exchangeKey]uint64{}
	type observedEdge struct {
		from, to uint64
		kind     string
		n        uint64
	}
	var edges []observedEdge
	wanted := make(map[uint64]bool)
	now := time.Now()
	add := func(from, to uint64, kind string, n uint64) {
		if from != to && n > 0 {
			edges = append(edges, observedEdge{from, to, kind, n})
			for _, id := range []uint64{from, to} {
				if w.resolveTracedName(id, now) == "" && len(wanted) < 4096 {
					wanted[id] = true
				}
			}
		}
	}
	if p := w.unixEdges; p != nil {
		s.Unix = "healthy"
		type side struct {
			group, n  uint64
			ambiguous bool
		}
		pairs := map[[2]uint64]side{}
		ok := drainEdgeMap(p.col.Maps["unix_bytes"], slice, func(k edgeID) uint64 { return k.Slice }, func(k edgeID, n uint64) {
			key := [2]uint64{k.From, k.To}
			old, exists := pairs[key]
			pairs[key] = side{k.Group, n + old.n, exists && (old.ambiguous || old.group != k.Group)}
		})
		for k, a := range pairs {
			if a.n == 0 {
				continue
			}
			b, exists := pairs[[2]uint64{k[1], k[0]}]
			if !exists || a.ambiguous || b.ambiguous {
				s.Unix = "partial"
				continue
			}
			add(a.group, b.group, "unix", a.n)
		}
		if !ok || !edgeMapComplete(p, slice) {
			s.Unix = "partial"
		}
	}
	if p := w.tcpEdges; p != nil {
		s.TCP = "healthy"
		type side struct {
			Group, Cookie, Bytes uint64
			Ambiguous            bool
		}
		type tuple struct{ A, B localEndpoint }
		sides := map[tuple]side{}
		ok := drainEdgeMap(p.col.Maps["tcp_endpoints"], slice, func(k tcpSide) uint64 { return k.Slice }, func(k tcpSide, n uint64) {
			key := tuple{k.Local, k.Remote}
			prev, exists := sides[key]
			sides[key] = side{k.Group, k.Cookie, n + prev.Bytes, exists && (prev.Ambiguous || prev.Cookie != k.Cookie || prev.Group != k.Group)}
		})
		for k, a := range sides {
			if a.Bytes == 0 {
				continue
			}
			b, found := sides[tuple{k.B, k.A}]
			if !found || b.Ambiguous || a.Ambiguous {
				s.TCP = "partial"
				continue
			}
			add(a.Group, b.Group, "tcp", a.Bytes)
		}
		if !ok || !edgeMapComplete(p, slice) {
			s.TCP = "partial"
		}
	}
	if len(wanted) > 0 {
		overflow := w.drainObserved(now)
		for id := range wanted {
			if w.resolveTracedName(id, now) != "" {
				delete(wanted, id)
			}
		}
		if (len(wanted) > 0 || overflow) && now.Sub(w.refreshed) >= 10*time.Second {
			_ = w.refreshNames(now, wanted)
		}
	}
	if s.TCP != "unavailable" || s.Unix != "unavailable" {
		s.System = &systemExchangeTotals{Incomplete: s.TCP != "healthy" || s.Unix != "healthy"}
	}
	for _, edge := range edges {
		a, b := w.groupName(edge.from), w.groupName(edge.to)
		if a != b {
			counts[exchangeKey{a, b, edge.kind}] += edge.n
			s.System.add(a, b, edge.n)
		} else if a == unknownCgroupLabel {
			s.Other += edge.n
		}
		if a == unknownCgroupLabel || b == unknownCgroupLabel {
			s.System.Incomplete = true
		}
	}
	for k, n := range counts {
		s.Rows = append(s.Rows, exchangeRow{k, n})
	}
	var bounded exchangeSummary
	bounded.merge(s)
	return bounded
}
