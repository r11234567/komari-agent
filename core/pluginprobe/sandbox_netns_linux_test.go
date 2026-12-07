//go:build linux

package pluginprobe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func buildTestDNSQuery(id uint16, name string, qtype, qclass uint16) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	buf.Write(hdr[:])
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	buf.Write(tail[:])
	return buf.Bytes()
}

func TestSandboxDNSPacketParseAndBuild(t *testing.T) {
	pktA := buildTestDNSQuery(0x1234, "Unlock.ICMP.ing", 1, 1)
	// Append an EDNS0 OPT additional section byte sequence to ensure parser accepts trailing sections.
	pktAWithEDNS := append(append([]byte(nil), pktA...), 0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	qname, qtype, qclass, qEnd, ok := parseDNSQuestion(pktAWithEDNS)
	if !ok || qname != "unlock.icmp.ing" || qtype != 1 || qclass != 1 || qEnd != len(pktA) {
		t.Fatalf("unexpected DNS question parse: ok=%v qname=%q qtype=%d qclass=%d qEnd=%d", ok, qname, qtype, qclass, qEnd)
	}

	respA := buildDNSResponse(pktAWithEDNS, qEnd, 0, 1, netip.MustParseAddr(sandboxNetIPv4))
	if binary.BigEndian.Uint16(respA[0:2]) != 0x1234 || binary.BigEndian.Uint16(respA[6:8]) != 1 {
		t.Fatalf("invalid DNS A response header: %x", respA[:12])
	}
	if !bytes.Equal(respA[len(respA)-4:], net.ParseIP(sandboxNetIPv4).To4()) {
		t.Fatalf("unexpected A answer IP bytes: %v", respA[len(respA)-4:])
	}

	respAAAA := buildDNSResponse(pktA, len(pktA), 0, 28, netip.MustParseAddr(sandboxNetIPv6))
	if binary.BigEndian.Uint16(respAAAA[6:8]) != 1 || !bytes.Equal(respAAAA[len(respAAAA)-16:], net.ParseIP(sandboxNetIPv6).To16()) {
		t.Fatalf("unexpected AAAA answer: %x", respAAAA)
	}

	respEmpty := buildDNSResponse(pktA, len(pktA), 0, 65, netip.Addr{})
	if binary.BigEndian.Uint16(respEmpty[6:8]) != 0 || respEmpty[3]&0x0f != 0 {
		t.Fatalf("expected empty NOERROR for HTTPS query: %x", respEmpty[:12])
	}

	respRefused := buildDNSResponse(pktA, len(pktA), 5, 1, netip.Addr{})
	if respRefused[3]&0x0f != 5 {
		t.Fatalf("expected RCODE=5 REFUSED: %x", respRefused[:12])
	}

	// Reject compression pointer and truncated packet.
	if _, _, _, _, ok := parseDNSQuestion([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1}); ok {
		t.Fatal("compressed question name must be rejected")
	}
	if _, _, _, _, ok := parseDNSQuestion([]byte{0, 1, 0, 0}); ok {
		t.Fatal("truncated packet must be rejected")
	}
}

func buildTestClientHelloRecord(sni string, paddingBytes int) []byte {
	var exts bytes.Buffer
	if sni != "" {
		var sniExt bytes.Buffer
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(3+len(sni)))
		sniExt.Write(l[:])
		sniExt.WriteByte(0)
		binary.BigEndian.PutUint16(l[:], uint16(len(sni)))
		sniExt.Write(l[:])
		sniExt.WriteString(sni)

		binary.Write(&exts, binary.BigEndian, uint16(0x0000))
		binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
		exts.Write(sniExt.Bytes())
	}
	if paddingBytes > 0 {
		binary.Write(&exts, binary.BigEndian, uint16(0x0015)) // padding ext
		binary.Write(&exts, binary.BigEndian, uint16(paddingBytes))
		exts.Write(make([]byte, paddingBytes))
	}

	var ch bytes.Buffer
	ch.Write([]byte{0x03, 0x03}) // legacy version
	ch.Write(make([]byte, 32))   // random
	ch.WriteByte(0)              // session_id_len
	binary.Write(&ch, binary.BigEndian, uint16(2))
	ch.Write([]byte{0x13, 0x01}) // TLS_AES_128_GCM_SHA256
	ch.Write([]byte{0x01, 0x00}) // compression null
	binary.Write(&ch, binary.BigEndian, uint16(exts.Len()))
	ch.Write(exts.Bytes())

	hsLen := ch.Len()
	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hs.WriteByte(byte(hsLen >> 16))
	hs.WriteByte(byte(hsLen >> 8))
	hs.WriteByte(byte(hsLen))
	hs.Write(ch.Bytes())
	return hs.Bytes()
}

func wrapTLSRecord(hs []byte) []byte {
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(&rec, binary.BigEndian, uint16(len(hs)))
	rec.Write(hs)
	return rec.Bytes()
}

type chunkedReader struct {
	data  []byte
	chunk int
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.chunk, len(r.data))
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

func TestReadTLSClientHelloSNI(t *testing.T) {
	// Single-record standard ClientHello.
	wire1 := wrapTLSRecord(buildTestClientHelloRecord("Api.OpenAI.com.", 0))
	sni, raw, err := readTLSClientHelloSNI(bufio.NewReaderSize(bytes.NewReader(wire1), 4096))
	if err != nil || sni != "api.openai.com" || !bytes.Equal(raw, wire1) {
		t.Fatalf("standard SNI failed: err=%v sni=%q rawMatch=%v", err, sni, bytes.Equal(raw, wire1))
	}

	// Large ~2000-byte PQ Chrome-like ClientHello split across 2 TLS records and tiny 17-byte reads.
	hsLarge := buildTestClientHelloRecord("unlock.icmp.ing", 1900)
	wireLarge := append(wrapTLSRecord(hsLarge[:900]), wrapTLSRecord(hsLarge[900:])...)
	sni2, raw2, err2 := readTLSClientHelloSNI(bufio.NewReaderSize(&chunkedReader{data: wireLarge, chunk: 17}, 16*1024))
	if err2 != nil || sni2 != "unlock.icmp.ing" || !bytes.Equal(raw2, wireLarge) {
		t.Fatalf("split large PQ ClientHello failed: err=%v sni=%q rawMatch=%v", err2, sni2, bytes.Equal(raw2, wireLarge))
	}

	// Reject missing SNI and IP-literal SNI.
	if _, _, err := readTLSClientHelloSNI(bufio.NewReader(bytes.NewReader(wrapTLSRecord(buildTestClientHelloRecord("", 0))))); !errors.Is(err, errProbePolicy) {
		t.Fatalf("expected errProbePolicy for empty SNI, got %v", err)
	}
	if _, _, err := readTLSClientHelloSNI(bufio.NewReader(bytes.NewReader(wrapTLSRecord(buildTestClientHelloRecord("1.1.1.1", 0))))); !errors.Is(err, errProbePolicy) {
		t.Fatalf("expected errProbePolicy for IP-literal SNI, got %v", err)
	}
}

func TestReadHTTPHostHeader(t *testing.T) {
	req1 := "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 4.itdog.cn\r\nUser-Agent: curl/8.0\r\n\r\nbody"
	br1 := bufio.NewReader(strings.NewReader(req1))
	host1, raw1, err := readHTTPHostHeader(br1)
	if err != nil || host1 != "4.itdog.cn" || string(raw1) != "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 4.itdog.cn\r\nUser-Agent: curl/8.0\r\n\r\n" {
		t.Fatalf("unexpected HTTP parse: err=%v host=%q raw=%q", err, host1, raw1)
	}
	rest, _ := io.ReadAll(br1)
	if string(rest) != "body" {
		t.Fatalf("HTTP body truncated or consumed: %q", rest)
	}

	reqPort80 := "GET / HTTP/1.1\r\nHost: Example.COM:80\r\n\r\n"
	host2, _, err := readHTTPHostHeader(bufio.NewReader(strings.NewReader(reqPort80)))
	if err != nil || host2 != "example.com" {
		t.Fatalf("port 80 should be normalized, got host=%q err=%v", host2, err)
	}

	reqBadPort := "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"
	if _, _, err := readHTTPHostHeader(bufio.NewReader(strings.NewReader(reqBadPort))); !errors.Is(err, errProbePolicy) {
		t.Fatalf("expected errProbePolicy for port 8080, got %v", err)
	}
}

func TestSandboxBwrapArgsOmitsUnshareNetOnlyWhenSharingNetNS(t *testing.T) {
	withUnshare := sandboxBwrapArgsWithNetNS("/usr/lib/komari/komari-host", SandboxExecCommand, nil, false, false)
	if !slices.Contains(withUnshare, "--unshare-net") {
		t.Fatalf("expected --unshare-net when not sharing pre-isolated netns: %v", withUnshare)
	}
	withoutUnshare := sandboxBwrapArgsWithNetNS("/usr/lib/komari/komari-host", SandboxExecCommand, nil, false, true)
	if slices.Contains(withoutUnshare, "--unshare-net") {
		t.Fatalf("must omit --unshare-net when entering pre-isolated netns: %v", withoutUnshare)
	}
	fallbackWithoutUnshare := sandboxBwrapArgsWithNetNS("/usr/lib/komari/komari-host", SandboxExecCommand, nil, true, true)
	if slices.Contains(fallbackWithoutUnshare, "--unshare-net") || slices.Contains(fallbackWithoutUnshare, "CAP_NET_ADMIN") {
		t.Fatalf("rootFallback sharing netns must neither unshare-net nor grant CAP_NET_ADMIN: %v", fallbackWithoutUnshare)
	}
}

func TestSandboxTransparentNetEndToEndRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("transparent netns end-to-end test requires root / CAP_NET_ADMIN")
	}
	tnet, err := startSandboxTransparentNet(t.Context(), 10)
	if err != nil {
		t.Fatalf("startSandboxTransparentNet failed: %v", err)
	}
	tempDir := tnet.tempDir
	mounts := tnet.Mounts()
	if !slices.Contains(mounts, "/etc/resolv.conf") || !slices.Contains(mounts, "/etc/hosts") {
		t.Fatalf("expected resolv.conf and hosts mounts, got %v", mounts)
	}

	// Verify DNS refuses localhost / literal IPs cleanly without touching upstream.
	resp := tnet.handleDNSQuery(t.Context(), buildTestDNSQuery(0x22, "localhost", 1, 1))
	if resp[3]&0x0f != 5 {
		t.Fatalf("expected localhost DNS REFUSED, got %x", resp[:12])
	}

	tnet.Close()
	if _, statErr := os.Stat(tempDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected temp dir %q removed on Close, got err=%v", tempDir, statErr)
	}
}
