package pluginprobe

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const maxMediaUnlockTunnels = 16
const maxMediaUnlockTunnelBytes = 8 << 20

var mediaUnlockNonpublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("fec0::/10"),
}

type mediaUnlockBroker struct {
	socket  *os.File
	nonce   string
	stop    context.CancelFunc
	close   func()
	denials mediaUnlockDenials
}

type mediaUnlockDenials struct {
	mu    sync.Mutex
	hosts []string
}

func (d *mediaUnlockDenials) record(host string, port uint16) {
	if len(host) > 253 || !mediaUnlockDNSName.MatchString(host) {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.hosts) < 8 && !slices.Contains(d.hosts, target) {
		d.hosts = append(d.hosts, target)
	}
}

func (d *mediaUnlockDenials) snapshot() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.hosts)
}

func (broker *mediaUnlockBroker) Close() {
	broker.stop()
	broker.socket.Close()
	broker.close()
}

func startMediaUnlockBroker(parent context.Context, hosts map[string]struct{}, family uint32, check bool) (*mediaUnlockBroker, error) {
	dir, err := os.MkdirTemp("/run", "komari-unlock-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "probe.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = os.Remove(dir)
		return nil, err
	}
	cleanup := func() {
		_ = listener.Close()
		_ = os.Remove(path)
		_ = os.Remove(dir)
	}
	// Bubblewrap resolves the inherited path descriptor as the sandbox user.
	// Restrict the socket to that group and authenticate each connection as well.
	if err := os.Chown(dir, 0, 65534); err != nil {
		cleanup()
		return nil, err
	}
	if err := os.Chmod(dir, 0710); err != nil {
		cleanup()
		return nil, err
	}
	if err := os.Chown(path, 0, 65534); err != nil {
		cleanup()
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		cleanup()
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		cleanup()
		return nil, err
	}
	ctx, stop := context.WithCancel(parent)
	nonce := rand.Text()
	broker := &mediaUnlockBroker{socket: os.NewFile(uintptr(fd), path), nonce: nonce, stop: stop, close: cleanup}
	go func() {
		slots := make(chan struct{}, maxMediaUnlockTunnels)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					defer conn.Close()
					defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
					_ = conn.SetDeadline(time.Now().Add(time.Second))
					key := make([]byte, len(nonce))
					if _, err := io.ReadFull(conn, key); err != nil || subtle.ConstantTimeCompare(key, []byte(nonce)) != 1 {
						return
					}
					if check {
						_, _ = conn.Write([]byte{1})
						return
					}
					serveMediaUnlockTunnel(ctx, conn, hosts, family, &broker.denials)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return broker, nil
}

func serveMediaUnlockTunnel(ctx context.Context, conn net.Conn, hosts map[string]struct{}, family uint32, denials *mediaUnlockDenials) {
	_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
	host, port, err := readMediaUnlockSOCKS(conn)
	if err != nil {
		return
	}
	response := []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, permitted := hosts[host]; !permitted || (port != 80 && port != 443) {
		denials.record(host, port)
		_, _ = conn.Write(response)
		return
	}
	lookup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	upstream, err := dialMediaUnlock(lookup, host, port, family)
	if err != nil {
		response[1] = 4
		_, _ = conn.Write(response)
		return
	}
	defer upstream.Close()
	defer context.AfterFunc(ctx, func() { _ = upstream.Close() })()
	_ = upstream.SetDeadline(time.Now().Add(32 * time.Second))
	response[1] = 0
	if _, err := conn.Write(response); err != nil {
		return
	}
	copyMediaUnlockTunnel(conn, upstream)
}

func readMediaUnlockSOCKS(conn io.ReadWriter) (string, uint16, error) {
	var header [5]byte
	reject := errors.New("media unlock proxy accepts SOCKS5 connections to DNS names")
	if _, err := io.ReadFull(conn, header[:2]); err != nil || header[0] != 5 || header[1] == 0 {
		return "", 0, reject
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(conn, methods); err != nil || !strings.ContainsRune(string(methods), 0) {
		return "", 0, reject
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return "", 0, reject
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 5 || header[1] != 1 || header[2] != 0 || header[3] != 3 || header[4] == 0 {
		return "", 0, reject
	}
	address := make([]byte, int(header[4])+2)
	if _, err := io.ReadFull(conn, address); err != nil {
		return "", 0, reject
	}
	host := strings.ToLower(strings.TrimSuffix(string(address[:len(address)-2]), "."))
	port := binary.BigEndian.Uint16(address[len(address)-2:])
	return host, port, nil
}

func dialMediaUnlock(ctx context.Context, host string, port uint16, family uint32) (net.Conn, error) {
	suffix := strconv.FormatUint(uint64(family), 10)
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip"+suffix, host)
	if err != nil {
		return nil, err
	}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	local := make(map[netip.Addr]bool, len(interfaces))
	for _, iface := range interfaces {
		if prefix, err := netip.ParsePrefix(iface.String()); err == nil {
			local[prefix.Addr().Unmap()] = true
		}
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	for _, candidate := range addresses {
		addr := candidate.Unmap()
		if local[addr] || !mediaUnlockAllowedIP(addr, family) {
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp"+suffix, net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("no public media unlock destination responded")
}

func mediaUnlockAllowedIP(addr netip.Addr, family uint32) bool {
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" || (family == 4) != addr.Is4() {
		return false
	}
	for _, prefix := range mediaUnlockNonpublic {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func forwardMediaUnlockConnections(listener net.Listener, nonce string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			upstream, err := net.DialTimeout("unix", "/egress.sock", time.Second)
			if err != nil {
				return
			}
			defer upstream.Close()
			_ = upstream.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := io.WriteString(upstream, nonce); err != nil {
				return
			}
			_ = upstream.SetWriteDeadline(time.Time{})
			copyMediaUnlockTunnel(conn, upstream)
		}()
	}
}

func copyMediaUnlockTunnel(a, b net.Conn) {
	copyInto := func(dst, src net.Conn) {
		_, _ = io.CopyN(dst, src, maxMediaUnlockTunnelBytes)
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyInto(a, b)
	}()
	copyInto(b, a)
	<-done
}
