//go:build linux

package pluginprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	sandboxNetIPv4           = "198.18.0.1"
	sandboxNetIPv6           = "fd7a:6b6f:6d61::1"
	maxSandboxEgressTunnels  = 128
	maxTransparentPeekBytes  = 16 * 1024
	maxDNSPacketBytes        = 2048
	sandboxDNSRecordTTLSecs  = 30
	sandboxTransparentIdleTO = 10 * time.Second
)

type dnsCacheKey struct {
	name   string
	family byte
}

type dnsCacheEntry struct {
	addrs     []netip.Addr
	notFound  bool
	blocked   bool
	expiresAt time.Time
}

// sandboxTransparentNet owns an isolated Linux network namespace configured with
// ONLY a loopback interface (no veth, no host addresses, no LAN routes). Host-side
// listeners bound to that netns expose Fake-DNS (:53) plus transparent HTTP (:80)
// and TLS SNI (:443) relays that apply full dialPublicEgress anti-SSRF and budget checks.
type sandboxTransparentNet struct {
	ns           netns.NsHandle
	ipv6Ready    bool
	resolvPath   string
	hostsPath    string
	nsswitchPath string
	tempDir      string
	stop         context.CancelFunc
	closers      []io.Closer
	budget       *sandboxEgressBudget
	dnsCache     sync.Map
}

func (n *sandboxTransparentNet) Mounts() []string {
	return []string{
		"--ro-bind", n.resolvPath, "/etc/resolv.conf",
		"--ro-bind", n.hostsPath, "/etc/hosts",
		"--ro-bind", n.nsswitchPath, "/etc/nsswitch.conf",
	}
}

func (n *sandboxTransparentNet) Close() {
	if n == nil {
		return
	}
	if n.stop != nil {
		n.stop()
	}
	for _, c := range n.closers {
		_ = c.Close()
	}
	if n.ns.IsOpen() {
		_ = n.ns.Close()
	}
	for _, p := range []string{n.resolvPath, n.hostsPath, n.nsswitchPath} {
		if p != "" {
			_ = os.Remove(p)
		}
	}
	if n.tempDir != "" {
		_ = os.Remove(n.tempDir)
	}
}

type netnsSetupResult struct {
	ns        netns.NsHandle
	ipv6Ready bool
	udp4DNS   net.PacketConn
	tcp4DNS   net.Listener
	tcp4HTTP  net.Listener
	tcp4TLS   net.Listener
	udp6DNS   net.PacketConn
	tcp6DNS   net.Listener
	tcp6HTTP  net.Listener
	tcp6TLS   net.Listener
	err       error
}

func startSandboxTransparentNet(parent context.Context, timeout time.Duration) (*sandboxTransparentNet, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("transparent sandbox network namespace requires root")
	}
	if timeout <= 0 {
		timeout = defaultSandboxExecTimeout
	}
	connDeadline := timeout + 5*time.Second

	ch := make(chan netnsSetupResult, 1)
	go func() {
		var res netnsSetupResult
		cleanupPartial := func(closers ...io.Closer) {
			for _, c := range closers {
				if c != nil {
					_ = c.Close()
				}
			}
		}

		runtime.LockOSThread()
		origNS, err := netns.Get()
		if err != nil {
			runtime.UnlockOSThread()
			ch <- netnsSetupResult{err: err}
			return
		}
		defer origNS.Close()

		newNS, err := netns.New()
		if err != nil {
			runtime.UnlockOSThread()
			ch <- netnsSetupResult{err: err}
			return
		}
		res.ns = newNS

		restoreNS := func() error {
			return netns.Set(origNS)
		}

		handle, err := netlink.NewHandleAt(newNS)
		if err != nil {
			_ = newNS.Close()
			if restoreNS() == nil {
				runtime.UnlockOSThread()
			}
			ch <- netnsSetupResult{err: err}
			return
		}
		lo, err := handle.LinkByName("lo")
		if err == nil {
			err = handle.LinkSetUp(lo)
		}
		if err == nil {
			_ = handle.AddrAdd(lo, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}})
			err = handle.AddrAdd(lo, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(sandboxNetIPv4).To4(), Mask: net.CIDRMask(32, 32)}})
		}
		if err != nil {
			handle.Close()
			_ = newNS.Close()
			if restoreNS() == nil {
				runtime.UnlockOSThread()
			}
			ch <- netnsSetupResult{err: fmt.Errorf("configure loopback in sandbox netns: %w", err)}
			return
		}

		v6Configured := handle.AddrAdd(lo, &netlink.Addr{
			IPNet: &net.IPNet{IP: net.ParseIP(sandboxNetIPv6).To16(), Mask: net.CIDRMask(128, 128)},
			Flags: unix.IFA_F_NODAD,
		}) == nil
		handle.Close()

		res.udp4DNS, err = net.ListenPacket("udp4", net.JoinHostPort(sandboxNetIPv4, "53"))
		if err == nil {
			res.tcp4DNS, err = net.Listen("tcp4", net.JoinHostPort(sandboxNetIPv4, "53"))
		}
		if err == nil {
			res.tcp4HTTP, err = net.Listen("tcp4", net.JoinHostPort(sandboxNetIPv4, "80"))
		}
		if err == nil {
			res.tcp4TLS, err = net.Listen("tcp4", net.JoinHostPort(sandboxNetIPv4, "443"))
		}
		if err != nil {
			cleanupPartial(res.udp4DNS, res.tcp4DNS, res.tcp4HTTP, res.tcp4TLS)
			_ = newNS.Close()
			if restoreNS() == nil {
				runtime.UnlockOSThread()
			}
			ch <- netnsSetupResult{err: fmt.Errorf("bind sandbox transparent IPv4 sockets: %w", err)}
			return
		}

		if v6Configured {
			var v6Err error
			res.udp6DNS, v6Err = net.ListenPacket("udp6", net.JoinHostPort(sandboxNetIPv6, "53"))
			if v6Err == nil {
				res.tcp6DNS, v6Err = net.Listen("tcp6", net.JoinHostPort(sandboxNetIPv6, "53"))
			}
			if v6Err == nil {
				res.tcp6HTTP, v6Err = net.Listen("tcp6", net.JoinHostPort(sandboxNetIPv6, "80"))
			}
			if v6Err == nil {
				res.tcp6TLS, v6Err = net.Listen("tcp6", net.JoinHostPort(sandboxNetIPv6, "443"))
			}
			if v6Err == nil {
				res.ipv6Ready = true
			} else {
				cleanupPartial(res.udp6DNS, res.tcp6DNS, res.tcp6HTTP, res.tcp6TLS)
				res.udp6DNS, res.tcp6DNS, res.tcp6HTTP, res.tcp6TLS = nil, nil, nil, nil
			}
		}

		if restoreErr := restoreNS(); restoreErr != nil {
			// Intentionally leave OS thread locked so Go runtime destroys it cleanly.
			cleanupPartial(res.udp4DNS, res.tcp4DNS, res.tcp4HTTP, res.tcp4TLS, res.udp6DNS, res.tcp6DNS, res.tcp6HTTP, res.tcp6TLS)
			_ = newNS.Close()
			ch <- netnsSetupResult{err: fmt.Errorf("restore host netns: %w", restoreErr)}
			return
		}
		runtime.UnlockOSThread()
		ch <- res
	}()

	setup := <-ch
	if setup.err != nil {
		return nil, setup.err
	}

	tempDir, err := os.MkdirTemp("/run", "komari-net-")
	if err != nil {
		for _, c := range []io.Closer{setup.udp4DNS, setup.tcp4DNS, setup.tcp4HTTP, setup.tcp4TLS, setup.udp6DNS, setup.tcp6DNS, setup.tcp6HTTP, setup.tcp6TLS} {
			if c != nil {
				_ = c.Close()
			}
		}
		if setup.ns.IsOpen() {
			_ = setup.ns.Close()
		}
		return nil, err
	}
	tnet := &sandboxTransparentNet{
		ns:        setup.ns,
		ipv6Ready: setup.ipv6Ready,
		tempDir:   tempDir,
		closers: []io.Closer{
			setup.udp4DNS, setup.tcp4DNS, setup.tcp4HTTP, setup.tcp4TLS,
		},
		budget: &sandboxEgressBudget{runUsed: &atomic.Int64{}, hourly: &sandboxHourlyEgress},
	}
	if setup.ipv6Ready {
		tnet.closers = append(tnet.closers, setup.udp6DNS, setup.tcp6DNS, setup.tcp6HTTP, setup.tcp6TLS)
	}

	if err := os.Chown(tempDir, 0, 65534); err != nil {
		tnet.Close()
		return nil, err
	}
	if err := os.Chmod(tempDir, 0710); err != nil {
		tnet.Close()
		return nil, err
	}

	var resolvBuf strings.Builder
	resolvBuf.WriteString("nameserver ")
	resolvBuf.WriteString(sandboxNetIPv4)
	resolvBuf.WriteByte('\n')
	if tnet.ipv6Ready {
		resolvBuf.WriteString("nameserver ")
		resolvBuf.WriteString(sandboxNetIPv6)
		resolvBuf.WriteByte('\n')
	}
	resolvBuf.WriteString("options single-request-reopen timeout:3 attempts:2\n")

	tnet.resolvPath = filepath.Join(tempDir, "resolv.conf")
	tnet.hostsPath = filepath.Join(tempDir, "hosts")
	tnet.nsswitchPath = filepath.Join(tempDir, "nsswitch.conf")
	for path, body := range map[string]string{
		tnet.resolvPath:   resolvBuf.String(),
		tnet.hostsPath:    "127.0.0.1 localhost\n::1 localhost\n",
		tnet.nsswitchPath: "hosts: files dns\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			tnet.Close()
			return nil, err
		}
	}

	ctx, stop := context.WithCancel(parent)
	tnet.stop = stop
	slots := make(chan struct{}, maxSandboxEgressTunnels)

	go tnet.serveDNSUDP(ctx, setup.udp4DNS, slots)
	go tnet.serveDNSTCP(ctx, setup.tcp4DNS, slots)
	go tnet.serveStreamRelay(ctx, setup.tcp4HTTP, slots, func(c net.Conn) {
		serveTransparentHTTP(ctx, c, connDeadline, 4, tnet.budget)
	})
	go tnet.serveStreamRelay(ctx, setup.tcp4TLS, slots, func(c net.Conn) {
		serveTransparentTLS(ctx, c, connDeadline, 4, tnet.budget)
	})
	if tnet.ipv6Ready {
		go tnet.serveDNSUDP(ctx, setup.udp6DNS, slots)
		go tnet.serveDNSTCP(ctx, setup.tcp6DNS, slots)
		go tnet.serveStreamRelay(ctx, setup.tcp6HTTP, slots, func(c net.Conn) {
			serveTransparentHTTP(ctx, c, connDeadline, 6, tnet.budget)
		})
		go tnet.serveStreamRelay(ctx, setup.tcp6TLS, slots, func(c net.Conn) {
			serveTransparentTLS(ctx, c, connDeadline, 6, tnet.budget)
		})
	}

	return tnet, nil
}

func (n *sandboxTransparentNet) serveDNSUDP(ctx context.Context, pc net.PacketConn, slots chan struct{}) {
	buf := make([]byte, maxDNSPacketBytes)
	for {
		num, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:num]...)
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				if resp := n.handleDNSQuery(ctx, pkt); len(resp) > 0 {
					_, _ = pc.WriteTo(resp, addr)
				}
			}()
		default:
		}
	}
}

func (n *sandboxTransparentNet) serveDNSTCP(ctx context.Context, ln net.Listener, slots chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
				for {
					_ = conn.SetDeadline(time.Now().Add(sandboxTransparentIdleTO))
					var lenBuf [2]byte
					if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
						return
					}
					msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
					if msgLen == 0 || msgLen > maxDNSPacketBytes {
						return
					}
					pkt := make([]byte, msgLen)
					if _, err := io.ReadFull(conn, pkt); err != nil {
						return
					}
					resp := n.handleDNSQuery(ctx, pkt)
					if len(resp) == 0 {
						return
					}
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
					if _, err := conn.Write(outLen[:]); err != nil {
						return
					}
					if _, err := conn.Write(resp); err != nil {
						return
					}
				}
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (n *sandboxTransparentNet) serveStreamRelay(ctx context.Context, ln net.Listener, slots chan struct{}, fn func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
				fn(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (n *sandboxTransparentNet) resolveCachedPublic(ctx context.Context, qname string, family byte) dnsCacheEntry {
	key := dnsCacheKey{name: qname, family: family}
	now := time.Now()
	if raw, ok := n.dnsCache.Load(key); ok {
		entry := raw.(dnsCacheEntry)
		if now.Before(entry.expiresAt) {
			return entry
		}
	}

	network := "ip4"
	if family == 6 {
		network = "ip6"
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resolved, err := net.DefaultResolver.LookupNetIP(lookupCtx, network, qname)
	entry := dnsCacheEntry{expiresAt: now.Add(sandboxDNSRecordTTLSecs * time.Second)}
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			entry.notFound = true
		}
		entry.expiresAt = now.Add(5 * time.Second)
		n.dnsCache.Store(key, entry)
		return entry
	}
	if len(resolved) > 64 {
		entry.blocked = true
		n.dnsCache.Store(key, entry)
		return entry
	}
	local, localErr := localProbeIPs()
	if localErr != nil {
		entry.blocked = true
		n.dnsCache.Store(key, entry)
		return entry
	}
	for _, candidate := range resolved {
		addr := candidate.Unmap()
		if !PublicProbeIP(addr) || local[addr] {
			entry.blocked = true
			n.dnsCache.Store(key, entry)
			return entry
		}
		if matchesEgressFamily(addr, family) {
			entry.addrs = append(entry.addrs, addr)
		}
	}
	n.dnsCache.Store(key, entry)
	return entry
}

func (n *sandboxTransparentNet) handleDNSQuery(ctx context.Context, pkt []byte) []byte {
	qname, qtype, qclass, qEnd, ok := parseDNSQuestion(pkt)
	if !ok {
		return nil
	}
	if qclass != 1 {
		return buildDNSResponse(pkt, qEnd, 5, qtype, netip.Addr{}) // REFUSED
	}
	if qname == "" || qname == "localhost" || strings.HasSuffix(qname, ".localhost") || len(qname) > 253 {
		return buildDNSResponse(pkt, qEnd, 5, qtype, netip.Addr{})
	}
	if _, err := netip.ParseAddr(strings.Trim(qname, "[]")); err == nil {
		return buildDNSResponse(pkt, qEnd, 5, qtype, netip.Addr{})
	}

	switch qtype {
	case 1: // A
		entry := n.resolveCachedPublic(ctx, qname, 4)
		if entry.blocked {
			return buildDNSResponse(pkt, qEnd, 5, qtype, netip.Addr{})
		}
		if len(entry.addrs) > 0 {
			return buildDNSResponse(pkt, qEnd, 0, qtype, netip.MustParseAddr(sandboxNetIPv4))
		}
		// Return NODATA (RCODE=0) so dual-stack resolvers still try AAAA without aborting.
		return buildDNSResponse(pkt, qEnd, 0, qtype, netip.Addr{})
	case 28: // AAAA
		if !n.ipv6Ready {
			return buildDNSResponse(pkt, qEnd, 0, qtype, netip.Addr{})
		}
		entry := n.resolveCachedPublic(ctx, qname, 6)
		if entry.blocked {
			return buildDNSResponse(pkt, qEnd, 5, qtype, netip.Addr{})
		}
		if len(entry.addrs) > 0 {
			return buildDNSResponse(pkt, qEnd, 0, qtype, netip.MustParseAddr(sandboxNetIPv6))
		}
		return buildDNSResponse(pkt, qEnd, 0, qtype, netip.Addr{})
	default:
		// Return empty NOERROR for non-A/AAAA records (e.g. HTTPS/SVCB/TXT) so clients never stall.
		return buildDNSResponse(pkt, qEnd, 0, qtype, netip.Addr{})
	}
}

func parseDNSQuestion(pkt []byte) (qname string, qtype, qclass uint16, qEnd int, ok bool) {
	if len(pkt) < 17 {
		return "", 0, 0, 0, false
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 != 0 {
		return "", 0, 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount != 1 {
		return "", 0, 0, 0, false
	}
	var b strings.Builder
	pos := 12
	for {
		if pos >= len(pkt) {
			return "", 0, 0, 0, false
		}
		labelLen := int(pkt[pos])
		pos++
		if labelLen == 0 {
			break
		}
		if labelLen >= 0xC0 || labelLen > 63 || pos+labelLen > len(pkt) {
			return "", 0, 0, 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(pkt[pos : pos+labelLen])
		if b.Len() > 253 {
			return "", 0, 0, 0, false
		}
		pos += labelLen
	}
	if pos+4 > len(pkt) {
		return "", 0, 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	qclass = binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
	qEnd = pos + 4
	return strings.ToLower(strings.TrimSuffix(b.String(), ".")), qtype, qclass, qEnd, true
}

func buildDNSResponse(req []byte, qEnd int, rcode byte, qtype uint16, answerIP netip.Addr) []byte {
	question := req[12:qEnd]
	resp := make([]byte, 12+len(question), 12+len(question)+28)
	copy(resp[:2], req[:2])
	reqFlags := binary.BigEndian.Uint16(req[2:4])
	respFlags := uint16(0x8080) | (reqFlags & 0x0100) | uint16(rcode&0x0f)
	if reqFlags&0x0100 != 0 {
		respFlags |= 0x0100
	}
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT
	copy(resp[12:], question)

	if rcode == 0 && answerIP.IsValid() {
		addrBytes := answerIP.AsSlice()
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT
		var rr [12]byte
		binary.BigEndian.PutUint16(rr[0:2], 0xC00C) // pointer to question QNAME at offset 12
		binary.BigEndian.PutUint16(rr[2:4], qtype)
		binary.BigEndian.PutUint16(rr[4:6], 1) // CLASS IN
		binary.BigEndian.PutUint32(rr[6:10], sandboxDNSRecordTTLSecs)
		binary.BigEndian.PutUint16(rr[10:12], uint16(len(addrBytes)))
		resp = append(resp, rr[:]...)
		resp = append(resp, addrBytes...)
	}
	return resp
}

func serveTransparentTLS(ctx context.Context, conn net.Conn, connDeadline time.Duration, family byte, budget *sandboxEgressBudget) {
	_ = conn.SetDeadline(time.Now().Add(sandboxTransparentIdleTO))
	br := bufio.NewReaderSize(conn, 16*1024)
	sni, rawHello, err := readTLSClientHelloSNI(br)
	if err != nil {
		return
	}
	upstream, dialErr := dialPublicEgress(ctx, sni, 443, family)
	if dialErr != nil {
		return
	}
	defer upstream.Close()
	defer context.AfterFunc(ctx, func() { _ = upstream.Close() })()
	_ = conn.SetDeadline(time.Now().Add(connDeadline))
	_ = upstream.SetDeadline(time.Now().Add(connDeadline))

	bw := &budgetedWriter{w: upstream, budget: budget, remaining: sandboxExecTunnelBytes}
	if _, err := bw.Write(rawHello); err != nil {
		return
	}
	copySandboxTunnelBuffered(conn, br, upstream, budget, sandboxExecTunnelBytes)
}

func readTLSClientHelloSNI(br *bufio.Reader) (string, []byte, error) {
	var raw bytes.Buffer
	var hs bytes.Buffer
	expectedLen := -1

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return "", nil, err
		}
		if hdr[0] != 0x16 {
			return "", nil, errors.New("expected TLS handshake record")
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > 16384 || raw.Len()+5+recLen > maxTransparentPeekBytes {
			return "", nil, errors.New("TLS ClientHello record exceeds limit")
		}
		raw.Write(hdr[:])
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return "", nil, err
		}
		raw.Write(payload)
		hs.Write(payload)

		if expectedLen < 0 && hs.Len() >= 4 {
			buf := hs.Bytes()
			if buf[0] != 0x01 {
				return "", nil, errors.New("expected TLS ClientHello message")
			}
			msgLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
			if msgLen < 38 || msgLen+4 > maxTransparentPeekBytes {
				return "", nil, errors.New("TLS ClientHello length out of bounds")
			}
			expectedLen = msgLen + 4
		}
		if expectedLen > 0 && hs.Len() >= expectedLen {
			break
		}
	}

	sni, err := parseClientHelloSNI(hs.Bytes()[4:expectedLen])
	if err != nil {
		return "", nil, err
	}
	if sni == "" || len(sni) > 253 {
		return "", nil, errProbePolicy
	}
	if _, err := netip.ParseAddr(strings.Trim(sni, "[]")); err == nil {
		return "", nil, errProbePolicy
	}
	return sni, raw.Bytes(), nil
}

func parseClientHelloSNI(ch []byte) (string, error) {
	// ClientHello: legacy_version(2) + random(32)
	pos := 34
	if len(ch) < pos+1 {
		return "", errors.New("truncated TLS ClientHello")
	}
	sidLen := int(ch[pos])
	pos += 1 + sidLen
	if len(ch) < pos+2 {
		return "", errors.New("truncated TLS ClientHello cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2 + csLen
	if len(ch) < pos+1 {
		return "", errors.New("truncated TLS ClientHello compression methods")
	}
	cmLen := int(ch[pos])
	pos += 1 + cmLen
	if pos == len(ch) {
		return "", nil
	}
	if len(ch) < pos+2 {
		return "", errors.New("truncated TLS ClientHello extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(ch[pos : pos+2]))
	pos += 2
	if len(ch) < pos+extTotal {
		return "", errors.New("truncated TLS ClientHello extensions")
	}
	end := pos + extTotal
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(ch[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(ch[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return "", errors.New("truncated TLS extension")
		}
		if extType == 0x0000 {
			ext := ch[pos : pos+extLen]
			if len(ext) < 2 {
				return "", errors.New("invalid SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if 2+listLen > len(ext) {
				return "", errors.New("invalid SNI list length")
			}
			ep := 2
			for ep+3 <= 2+listLen {
				nameType := ext[ep]
				nameLen := int(binary.BigEndian.Uint16(ext[ep+1 : ep+3]))
				ep += 3
				if ep+nameLen > 2+listLen {
					return "", errors.New("invalid SNI host length")
				}
				if nameType == 0 && nameLen > 0 {
					return strings.ToLower(strings.TrimSuffix(string(ext[ep:ep+nameLen]), ".")), nil
				}
				ep += nameLen
			}
			return "", nil
		}
		pos += extLen
	}
	return "", nil
}

func serveTransparentHTTP(ctx context.Context, conn net.Conn, connDeadline time.Duration, family byte, budget *sandboxEgressBudget) {
	_ = conn.SetDeadline(time.Now().Add(sandboxTransparentIdleTO))
	br := bufio.NewReaderSize(conn, 16*1024)
	host, rawHdr, err := readHTTPHostHeader(br)
	if err != nil {
		status := "400 Bad Request"
		if errors.Is(err, errProbePolicy) {
			status = "403 Forbidden"
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\nConnection: close\r\n\r\n")
		return
	}
	upstream, dialErr := dialPublicEgress(ctx, host, 80, family)
	if dialErr != nil {
		status := "502 Bad Gateway"
		if errors.Is(dialErr, errProbePolicy) {
			status = "403 Forbidden"
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()
	defer context.AfterFunc(ctx, func() { _ = upstream.Close() })()
	_ = conn.SetDeadline(time.Now().Add(connDeadline))
	_ = upstream.SetDeadline(time.Now().Add(connDeadline))

	bw := &budgetedWriter{w: upstream, budget: budget, remaining: sandboxExecTunnelBytes}
	if _, err := bw.Write(rawHdr); err != nil {
		return
	}
	copySandboxTunnelBuffered(conn, br, upstream, budget, sandboxExecTunnelBytes)
}

func readHTTPHostHeader(br *bufio.Reader) (string, []byte, error) {
	var raw bytes.Buffer
	lineCount := 0
	var hostHeader string
	haveHost := false

	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if raw.Len()+len(line) > maxTransparentPeekBytes {
				return "", nil, errors.New("HTTP header exceeds limit")
			}
			raw.Write(line)
			trimmed := strings.TrimRight(string(line), "\r\n")
			if lineCount == 0 {
				parts := strings.Split(trimmed, " ")
				if len(parts) != 3 || parts[0] == "" || !strings.HasPrefix(parts[2], "HTTP/") {
					return "", nil, errors.New("invalid HTTP request line")
				}
			} else if trimmed == "" {
				break
			} else if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
				key := strings.TrimSpace(trimmed[:colon])
				if strings.EqualFold(key, "Host") {
					val := strings.TrimSpace(trimmed[colon+1:])
					if haveHost && !strings.EqualFold(hostHeader, val) {
						return "", nil, errors.New("conflicting Host headers")
					}
					hostHeader = val
					haveHost = true
				}
			}
			lineCount++
			if lineCount > 128 {
				return "", nil, errors.New("too many HTTP headers")
			}
		}
		if err != nil {
			return "", nil, err
		}
	}

	if !haveHost || hostHeader == "" {
		return "", nil, errors.New("missing Host header")
	}
	host := hostHeader
	if strings.HasPrefix(host, "[") {
		return "", nil, errProbePolicy
	}
	if h, port, splitErr := net.SplitHostPort(hostHeader); splitErr == nil {
		if port != "80" {
			return "", nil, errProbePolicy
		}
		host = h
	} else if strings.Contains(hostHeader, ":") {
		return "", nil, errors.New("malformed Host header")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 {
		return "", nil, errProbePolicy
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", nil, errProbePolicy
	}
	return host, raw.Bytes(), nil
}
