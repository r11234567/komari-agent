package trafficwatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// AutomaticConfig finds the interface used by the default Internet route.
// Read the kernel's main routing table without probing destination addresses.
func AutomaticConfig(stateDir string) (Config, error) {
	var policy struct {
		Interface   string `json:"interface"`
		SevereBytes uint64 `json:"severe_bytes_per_two_minutes"`
	}
	path := filepath.Join(stateDir, "managed-policy.json")
	if _, err := os.Lstat(path); err == nil {
		if err := hostops.TrustedPath(path); err != nil {
			return Config{}, err
		}
		body, err := readBoundedFile(path, 4096)
		if err != nil {
			return Config{}, err
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&policy); err != nil {
			return Config{}, err
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			return Config{}, errors.New("expected one managed traffic policy")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Config{}, err
	}
	if policy.SevereBytes > 1<<50 {
		return Config{}, errors.New("severe traffic threshold exceeds 1 PiB")
	}
	if policy.Interface != "" {
		cfg, err := ManagedConfig(stateDir, policy.Interface)
		cfg.SevereBytes = policy.SevereBytes
		return cfg, err
	}
	best := [2]int{}
	for i, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return Config{}, err
		}
		priority := int(^uint(0) >> 1)
		for _, route := range routes {
			if route.Dst != nil {
				ones, _ := route.Dst.Mask.Size()
				if ones != 0 {
					continue
				}
			}
			if route.Type != unix.RTN_UNICAST || route.LinkIndex == 0 || route.Priority >= priority {
				continue
			}
			best[i], priority = route.LinkIndex, route.Priority
		}
	}
	if best[0] == 0 {
		best[0] = best[1]
	}
	iface, err := net.InterfaceByIndex(best[0])
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return Config{}, errors.New("no usable default-route interface")
	}
	cfg, err := ManagedConfig(stateDir, iface.Name)
	if err != nil {
		return Config{}, err
	}
	if best[1] != 0 && best[1] != best[0] {
		cfg.SplitRoute = true
	}
	cfg.SevereBytes = policy.SevereBytes
	return cfg, nil
}

func ManagedConfig(stateDir, name string) (Config, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || !ifaceName.MatchString(name) {
		return Config{}, errors.New("no usable traffic interface")
	}
	limits := thresholds{Fast: 2_000_000_000, Slow: 5_000_000_000, Sustained: 10_000_000_000}
	return Config{Sampler: "ebpf", Interface: name, StateDir: stateDir, Managed: true, Thresholds: limits,
		LocalAddresses: interfaceAddresses(iface)}, nil
}

func interfaceAddresses(iface *net.Interface) []netip.Addr {
	addresses, _ := readInterfaceAddresses(iface)
	return addresses
}

func readInterfaceAddresses(iface *net.Interface) ([]netip.Addr, error) {
	raw, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	for _, value := range raw {
		p, err := netip.ParsePrefix(value.String())
		if err == nil && p.Addr().IsGlobalUnicast() {
			addresses = append(addresses, p.Addr().Unmap())
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), nil
}

func automaticConfigForInterface(name string, source netip.Addr, addresses []netip.Addr, stateDir string) Config {
	slices.SortFunc(addresses, netip.Addr.Compare)
	addresses = slices.Compact(addresses)
	local := []netip.Addr{source}
	for _, addr := range addresses {
		if addr != source && len(local) < 16 {
			local = append(local, addr)
		}
	}
	return Config{
		Sampler: "ebpf", Interface: name, LocalAddresses: local, StateDir: stateDir,
		Thresholds: defaultThresholds(),
	}
}
