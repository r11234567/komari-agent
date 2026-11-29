package trafficwatch

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	trafficPriority = 49137
	trafficHandle   = 0x4b4d01
)

type classicHook struct {
	parent uint32
	name   string
}

var classicHooks = [2]classicHook{
	{netlink.HANDLE_MIN_INGRESS, "km_traffic_ingress"},
	{netlink.HANDLE_MIN_EGRESS, "km_traffic_egress"},
}

// A reserved slot alone is not proof of ownership. If an operator is already
// using it, report a collision rather than replacing or deleting their rule.
func (h classicHook) owned(dev netlink.Link) (*netlink.BpfFilter, error) {
	list, err := netlink.FilterList(dev, h.parent)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINVAL) {
		return nil, nil // no clsact on this link
	}
	if err != nil {
		return nil, err
	}
	for _, filter := range list {
		a := filter.Attrs()
		if a.Priority != trafficPriority || a.Protocol != unix.ETH_P_ALL {
			continue
		}
		b, ok := filter.(*netlink.BpfFilter)
		if ok && b.Handle == trafficHandle && (b.Chain == nil || *b.Chain == 0) && b.Name == h.name && b.DirectAction {
			return b, nil
		}
		return nil, fmt.Errorf("classic TC priority %d already in use", trafficPriority)
	}
	return nil, nil
}

func removeClassic(dev netlink.Link) error {
	for _, hook := range classicHooks {
		filter, err := hook.owned(dev)
		if err != nil {
			return err
		}
		if filter != nil {
			if err := netlink.FilterDel(filter); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
		}
	}
	return nil
}

func attachClassic(dev netlink.Link, collection *ebpf.Collection) (func(), error) {
	q := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: dev.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT,
	}}
	if err := netlink.QdiscAdd(q); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	cleanup := func() {} // Never remove the qdisc, which can be shared.
	for idx, hook := range classicHooks {
		previous, err := hook.owned(dev)
		if err != nil {
			cleanup()
			return nil, err
		}
		name := [2]string{"capture_ingress", "capture_egress"}[idx]
		program := collection.Programs[name]
		info, err := program.Info()
		if err != nil {
			cleanup()
			return nil, err
		}
		id, ok := info.ID()
		if !ok {
			cleanup()
			return nil, errors.New("classic TC program has no kernel identity")
		}
		filter := &netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{
			LinkIndex: dev.Attrs().Index, Parent: hook.parent, Handle: trafficHandle,
			Priority: trafficPriority, Protocol: unix.ETH_P_ALL,
		}, Fd: program.FD(), Name: hook.name, DirectAction: true}
		if previous == nil {
			err = netlink.FilterAdd(filter) // exclusive create
		} else {
			err = netlink.FilterReplace(filter)
		}
		if err != nil {
			cleanup()
			return nil, err
		}
		prior := cleanup
		cleanup = func() {
			if current, err := hook.owned(dev); err == nil && current != nil && current.Id == int(id) {
				_ = netlink.FilterDel(current)
			}
			prior()
		}
	}
	return cleanup, nil
}
