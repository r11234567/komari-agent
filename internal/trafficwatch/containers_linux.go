package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"log"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

//go:embed ebpf/containers_bpfel.o
var containersLE []byte

//go:embed ebpf/containers_bpfeb.o
var containersBE []byte

type containerPaths struct {
	*programCollector
	ids        map[uint64]string
	names      map[string]string
	checked    map[string]time.Time
	bridges    map[uint32]string
	kinds      map[uint32]string
	locals     map[netip.Addr]bool
	selected   uint32
	hostCookie uint64
	limited    bool
}

func openContainerPaths(w *workloadsCollector) (*containerPaths, error) {
	raw := containersLE
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		raw = containersBE
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	// Route witnesses are independently optional. Socket rows with no confirmed
	// route remain unknown, including on kernels without the tracing hooks.
	forward := spec.Copy()
	delete(spec.Programs, "remember_ns")
	delete(spec.Programs, "forward4")
	delete(spec.Programs, "forward6")
	for name := range spec.Programs {
		if strings.HasPrefix(name, "host_path_") == w.compat {
			delete(spec.Programs, name)
		}
	}
	col, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	c := &containerPaths{programCollector: &programCollector{col: col}, selected: w.config.Index, hostCookie: w.config.NetNS}
	var ns syscall.Stat_t
	err = syscall.Stat("/proc/self/ns/net", &ns)
	if err == nil {
		err = col.Maps["path_config"].Put(uint32(0), struct {
			Offset  uint64
			NS, Pad uint32
		}{w.config.Offset, uint32(ns.Ino), 0})
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	cg, err := os.Open(cgroupRoot)
	if err != nil {
		c.Close()
		return nil, err
	}
	defer cg.Close()
	for name, prog := range col.Programs {
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: prog, Attach: spec.Programs[name].AttachType})
		if err != nil {
			c.Close()
			return nil, err
		}
		c.links = append(c.links, l)
	}
	optional := []string{"forward4", "forward6"}
	if w.compat {
		optional = append(optional, "remember_ns")
		fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if e == nil {
			c.hostCookie, _ = unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
			unix.Close(fd)
		}
	}
	for _, name := range optional {
		ps := forward.Copy()
		for n := range ps.Programs {
			if n != name {
				delete(ps.Programs, n)
			}
		}
		repl := map[string]*ebpf.Map{}
		for n, m := range col.Maps {
			repl[n] = m
		}
		collection, e := ebpf.NewCollectionWithOptions(ps, ebpf.CollectionOptions{MapReplacements: repl})
		if e == nil {
			var l link.Link
			if name == "remember_ns" {
				l, e = link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: collection.Programs[name], Attach: ebpf.AttachCGroupInetSockCreate})
			} else {
				l, e = link.AttachTracing(link.TracingOptions{Program: collection.Programs[name]})
			}
			if e == nil {
				c.links = append(c.links, l)
			}
			collection.Close()
		}
		if e != nil {
			if name != "remember_ns" {
				c.limited = true
			}
			log.Printf("Optional container %s route witness unavailable: %v", name, e)
		}
	}
	return c, nil
}
func syncSet[K comparable](m *ebpf.Map, old, new map[K]string) bool {
	ok := true
	for k := range old {
		if _, yes := new[k]; !yes {
			if err := m.Delete(k); err != nil {
				ok = false
			}
		}
	}
	for k := range new {
		if err := m.Put(k, uint8(1)); err != nil {
			ok = false
		}
	}
	return ok
}
func (c *containerPaths) refresh(groups map[uint64]string) bool {
	ids := map[uint64]string{}
	names := map[string]string{}
	checked := map[string]time.Time{}
	now := time.Now()
	budget := 32
	for g, label := range groups {
		m := containerScope.FindStringSubmatch(label)
		if m == nil {
			continue
		}
		id := m[2]
		ids[g] = id
		if _, exists := names[id]; !exists {
			names[id] = c.names[id]
			checked[id] = c.checked[id]
			if m[1] == "docker" && budget > 0 && now.Sub(checked[id]) >= 5*time.Minute {
				names[id] = dockerName("/var/lib/docker/containers", id)
				checked[id] = now
				budget--
			}
		}
	}
	links, err := netlink.LinkList()
	if err != nil {
		return false
	}
	kinds := map[uint32]string{}
	bridges := map[uint32]string{}
	locals := map[netip.Addr]bool{}
	for _, l := range links {
		idx := uint32(l.Attrs().Index)
		kind := l.Type()
		kinds[idx] = kind
		if len(ids) > 0 && (kind == "bridge" || kind == "veth") {
			if kind == "bridge" {
				bridges[idx] = kind
			}
			as, e := netlink.AddrList(l, netlink.FAMILY_ALL)
			if e != nil {
				return false
			}
			for _, v := range as {
				if ip, ok := netip.AddrFromSlice(v.IP); ok {
					locals[ip.Unmap()] = true
				}
			}
		}
	}
	// Reserve the finite kernel slots for actual bridges before their veth ports.
	complete := len(bridges) <= 256
	for _, l := range links {
		idx := uint32(l.Attrs().Index)
		if len(ids) == 0 || l.Type() != "veth" {
			continue
		}
		if len(bridges) < 256 {
			bridges[idx] = "veth"
		} else {
			complete = false
		}
	}
	ok := syncSet(c.col.Maps["host_bridges"], c.bridges, bridges)
	ok = syncSet(c.col.Maps["container_ids"], c.ids, ids) && ok
	c.ids, c.names, c.kinds, c.locals = ids, names, kinds, locals
	c.checked, c.bridges = checked, bridges
	return ok && complete
}

type wireFlow struct {
	Src, Dst [16]byte
	SP, DP   uint16
	Proto    uint8
	Pad      [3]byte
}
type pathSocket struct {
	Slice, Group uint64
	F            wireFlow
	In, Idx      uint32
	Cookie       uint64
}
type pathWitness struct {
	Slice   uint64
	F       wireFlow
	In, Out uint32
}
type routePair struct{ in, out uint32 }

func vpnLink(kind string) bool {
	switch kind {
	case "wireguard", "tun", "tuntap", "xfrm", "ppp":
		return true
	}
	return false
}

func (c *containerPaths) hostPath(k pathSocket) string {
	if k.Cookie == 0 || k.Cookie != c.hostCookie || k.Idx == 0 {
		return "unknown"
	}
	if vpnLink(c.kinds[k.Idx]) {
		return "vpn"
	}
	if k.Idx == c.selected {
		return "uplink"
	}
	return "unknown"
}

func (c *containerPaths) read(at time.Time, w *workloadsCollector) containerSummary {
	s := containerSummary{State: "healthy"}
	if c.limited || !w.containerTopology {
		s.State = "partial"
	}
	slot := uint64(at.UnixNano() / int64(captureSlice))
	routes := map[wireFlow]routePair{}
	wm := c.col.Maps["path_witness"]
	var k pathWitness
	var bit uint8
	var used []pathWitness
	it := wm.Iterate()
	for it.Next(&k, &bit) {
		if k.Slice > slot {
			continue
		}
		used = append(used, k)
		if k.Slice == slot {
			r := routePair{k.In, k.Out}
			if old, ok := routes[k.F]; ok && old != r {
				r = routePair{}
			}
			routes[k.F] = r
		}
	}
	if it.Err() != nil {
		s.State = "partial"
	}
	for _, k := range used {
		if wm.Delete(k) != nil {
			s.State = "partial"
		}
	}
	type endpoint struct {
		f  wireFlow
		in uint32
	}
	type owner struct {
		g         uint64
		ambiguous bool
	}
	peers := map[endpoint]owner{}
	rows := map[pathSocket]uint64{}
	ok := drainEdgeMap(c.col.Maps["path_sockets"], slot, func(k pathSocket) uint64 { return k.Slice }, func(k pathSocket, n uint64) {
		id := c.ids[k.Group]
		if id != "" {
			rows[k] = n
		} else {
			local := k.F.Src
			if k.In != 0 {
				local = k.F.Dst
			}
			if !c.locals[netip.AddrFrom16(local).Unmap()] || !strings.HasSuffix(w.groupName(k.Group), ".service") {
				return
			}
		}
		key := endpoint{k.F, k.In}
		prev, exists := peers[key]
		peers[key] = owner{k.Group, exists && (prev.ambiguous || prev.g != k.Group)}
	})
	if !ok {
		s.State = "partial"
	}
	var loss []struct{ Slot, N uint64 }
	if c.col.Maps["path_loss"].Lookup(uint32(slot%32), &loss) != nil {
		s.State = "partial"
	}
	for _, v := range loss {
		if v.Slot == slot && v.N != 0 {
			s.State = "partial"
		}
	}
	by := map[containerKey]Traffic{}
	for k, n := range rows {
		id := c.ids[k.Group]
		path, peer := "unknown", ""
		r := routes[k.F]
		idx, bridgeSide := r.out, r.in
		if k.In != 0 {
			idx = r.in
			bridgeSide = r.out
		}
		kind := c.kinds[idx]
		own := peers[endpoint{k.F, k.In}]
		if idx != 0 && c.bridges[bridgeSide] != "" && !own.ambiguous {
			switch {
			case vpnLink(kind):
				path = "vpn"
			case idx == c.selected:
				path = "uplink"
			}
		}
		if path == "unknown" && !own.ambiguous {
			path = c.hostPath(k)
		}
		if path == "unknown" && !own.ambiguous {
			candidate := peers[endpoint{k.F, k.In ^ 1}]
			match := candidate.g
			if match != 0 && match != k.Group && !candidate.ambiguous {
				if cid := c.ids[match]; cid != "" {
					path = "container_peer"
					peer = cid
				} else {
					path = "host_service"
					peer = w.groupName(match)
				}
			}
		}
		if path == "unknown" {
			s.State = "partial"
		}
		key := containerKey{id, path, peer}
		v := by[key]
		if k.In != 0 {
			v.RX += n
		} else {
			v.TX += n
		}
		by[key] = v
	}
	for k, v := range by {
		s.Rows = append(s.Rows, containerRow{k, c.names[k.ID], v})
	}
	var bounded containerSummary
	bounded.merge(s)
	return bounded
}
