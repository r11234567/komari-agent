package pluginprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/net/publicsuffix"
	"google.golang.org/protobuf/proto"
)

var errProbePolicy = errors.New("destination excluded by probe policy")

// PublicProbeIP checks the IP that will be dialed, after DNS resolution.
func PublicProbeIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" || addr.Is6() && !probeGlobalIPv6.Contains(addr) {
		return false
	}
	for _, block := range probeNonpublic {
		if block.Contains(addr) {
			return false
		}
	}
	return true
}

var probeGlobalIPv6 = netip.MustParsePrefix("2000::/3")

var probeNonpublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fec0::/10"),
}

func localProbeIPs() (map[netip.Addr]bool, error) {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	local := make(map[netip.Addr]bool, len(interfaces))
	for _, iface := range interfaces {
		prefix, err := netip.ParsePrefix(iface.String())
		if err != nil {
			return nil, err
		}
		local[prefix.Addr().Unmap()] = true
	}
	return local, nil
}

func checkProbeDestinations(addresses []netip.Addr, family uint32, local map[netip.Addr]bool) error {
	for _, addr := range addresses {
		if !PublicProbeIP(addr) || addr.Unmap().Is4() != (family == 4) || local[addr.Unmap()] {
			return errProbePolicy
		}
	}
	return nil
}

func dialPublicProbe(ctx context.Context, family uint32, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errProbePolicy
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip"+strconv.Itoa(int(family)), host)
	if err != nil {
		return nil, err
	}
	network := "tcp" + strconv.Itoa(int(family))
	if len(addresses) == 0 {
		return nil, errors.New("address family unavailable")
	}
	if len(addresses) > 64 {
		return nil, errProbePolicy
	}
	local, err := localProbeIPs()
	if err != nil {
		return nil, errProbePolicy
	}
	if err := checkProbeDestinations(addresses, family, local); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	for _, addr := range addresses {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("address connection failed")
}

func RunHTTPProbe(ctx context.Context, request *pluginjobv1.HttpProbeRequest) *pluginjobv1.HttpProbeResult {
	newTransport := func(family uint32) http.RoundTripper {
		return &http.Transport{
			DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				return dialPublicProbe(ctx, family, address)
			},
			// A fresh HTTP/1 connection per exchange prevents hidden retries
			// on reusable connections and avoids inheriting system proxy policy.
			DisableKeepAlives: true, DisableCompression: true,
			MaxResponseHeaderBytes: 16 << 10,
		}
	}
	return runHTTPProbe(ctx, request, newTransport)
}

func RunTCPProbe(parent context.Context, request *pluginjobv1.TcpProbeRequest) *pluginjobv1.TcpProbeResult {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := dialPublicProbe(ctx, request.IpFamily, net.JoinHostPort(request.Host, strconv.Itoa(int(request.Port))))
	if err != nil {
		return &pluginjobv1.TcpProbeResult{Error: probeExchangeError(ctx, err)}
	}
	conn.Close()
	return &pluginjobv1.TcpProbeResult{Reachable: true, LatencyMs: uint32(min(time.Since(start).Milliseconds(), 10000))}
}

func runHTTPProbe(parent context.Context, request *pluginjobv1.HttpProbeRequest, transport func(uint32) http.RoundTripper) *pluginjobv1.HttpProbeResult {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	type session struct {
		jar   http.CookieJar
		steps []int
	}
	var work []*session
	sessions := map[string]*session{}
	for i, step := range request.Steps {
		if step.Session == "" {
			work = append(work, &session{steps: []int{i}})
			continue
		}
		current := sessions[step.Session]
		if current == nil {
			jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
			current = &session{jar: jar}
			sessions[step.Session] = current
			work = append(work, current)
		}
		current.steps = append(current.steps, i)
	}
	report := &pluginjobv1.HttpProbeResult{Items: make([]*pluginjobv1.HttpProbeItem, len(request.Steps))}
	var count atomic.Int32
	var workers sync.WaitGroup
	groups := make(chan *session, len(work))
	for _, group := range work {
		groups <- group
	}
	close(groups)
	for range min(4, len(work)) {
		workers.Go(func() {
			for group := range groups {
				tokens := make(map[string]string)
				for _, index := range group.steps {
					step := request.Steps[index]
					token := tokens[step.BearerFromStep]
					if step.BearerFromStep != "" && token == "" {
						report.Items[index] = &pluginjobv1.HttpProbeItem{Id: step.Id, Error: "dependency"}
						continue
					}
					item := runHTTPProbeStep(ctx, step, transport(step.IpFamily), group.jar, token, &count)
					if step.ExtractTokenField != "" {
						if item.Error == "" && !item.Truncated {
							tokens[step.Id] = extractProbeToken(step, item)
						}
						item.Body = nil // Never return the source response containing the token.
						for _, hop := range item.Hops {
							hop.Headers = nil
							hop.Url = step.Url
						}
					} else if token != "" {
						item.Body = bytes.ReplaceAll(item.Body, []byte(token), []byte("[redacted]"))
						item.Truncated = item.Truncated || len(item.Body) > pluginjob.MaxHTTPBody
						item.Body = item.Body[:min(len(item.Body), pluginjob.MaxHTTPBody)]
						for _, hop := range item.Hops {
							if strings.Contains(hop.Url, token) {
								hop.Url = step.Url
							}
							for name, value := range hop.Headers {
								if strings.Contains(value, token) {
									delete(hop.Headers, name)
								}
							}
						}
					}
					report.Items[index] = item
				}
			}
		})
	}
	workers.Wait()
	// Preserve one status per step even when the combined response is large.
	for i := len(report.Items) - 1; i >= 0 && proto.Size(report) > pluginjob.MaxHTTPResult; i-- {
		item := report.Items[i]
		if len(item.Body) > 0 {
			item.Body = nil
			item.Truncated = true
		}
	}
	for i := len(report.Items) - 1; i >= 0 && proto.Size(report) > pluginjob.MaxHTTPResult; i-- {
		report.Items[i] = &pluginjobv1.HttpProbeItem{Id: report.Items[i].Id, Error: "budget", Truncated: true}
	}
	return report
}

func runHTTPProbeStep(ctx context.Context, step *pluginjobv1.HttpProbeStep, transport http.RoundTripper, jar http.CookieJar, token string, count *atomic.Int32) *pluginjobv1.HttpProbeItem {
	item := &pluginjobv1.HttpProbeItem{Id: step.Id}
	current, method, body := step.Url, step.Method, step.Body
	for {
		if ctx.Err() != nil {
			item.Error = "timeout"
			return item
		}
		if !pluginjob.ValidProbeURL(current) {
			item.Error = "policy"
			return item
		}
		if count.Add(1) > pluginjob.MaxHTTPExchanges {
			item.Error = "budget"
			return item
		}
		exchange, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(exchange, method, current, bytes.NewReader(body))
		if err != nil {
			cancel()
			item.Error = "policy"
			return item
		}
		for key, value := range step.Headers {
			req.Header.Set(key, value)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		client := &http.Client{Transport: transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		res, err := client.Do(req)
		if err != nil {
			item.Error = probeExchangeError(exchange, err)
			cancel()
			return item
		}
		hop := &pluginjobv1.HttpProbeHop{Url: current, Status: uint32(res.StatusCode)}
		for _, name := range []string{"Content-Type", "Content-Language", "Location"} {
			if value := res.Header.Get(name); len(value) > 0 && len(value) <= 2048 {
				if !hasProbeHeaderControl(value) {
					if hop.Headers == nil {
						hop.Headers = make(map[string]string)
					}
					hop.Headers[name] = value
				}
			}
		}
		item.Hops = append(item.Hops, hop)
		if len(item.Hops) <= int(step.MaxRedirects) && isProbeRedirect(res.StatusCode) && res.Header.Get("Location") != "" {
			next, locationErr := req.URL.Parse(res.Header.Get("Location"))
			res.Body.Close()
			cancel()
			if locationErr != nil {
				item.Error = "redirect"
				return item
			}
			next.Fragment, next.RawFragment = "", "" // Fragments are never sent over HTTP.
			// A caller's POST body is scoped to the original origin.
			if (token != "" || len(body) != 0 && (res.StatusCode == 307 || res.StatusCode == 308)) &&
				!pluginjob.SameProbeOrigin(step.Url, next.String()) {
				item.Error = "policy"
				return item
			}
			if req.URL.Scheme == "https" && next.Scheme == "http" {
				item.Error = "policy"
				return item
			}
			if res.StatusCode != 307 && res.StatusCode != 308 && method != http.MethodHead {
				method, body = http.MethodGet, nil
			}
			current = next.String()
			continue
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, pluginjob.MaxHTTPBody+1))
		res.Body.Close()
		if err != nil {
			item.Error = probeExchangeError(exchange, err)
		}
		cancel()
		item.Truncated = len(data) > pluginjob.MaxHTTPBody
		item.Body = data[:min(len(data), pluginjob.MaxHTTPBody)]
		return item
	}
}

func probeExchangeError(ctx context.Context, err error) string {
	if errors.Is(err, errProbePolicy) {
		return "policy"
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "network"
}

func isProbeRedirect(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	default:
		return false
	}
}

var probeToken = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)

func extractProbeToken(step *pluginjobv1.HttpProbeStep, item *pluginjobv1.HttpProbeItem) string {
	if len(item.Hops) == 0 {
		return ""
	}
	hop := item.Hops[len(item.Hops)-1]
	if hop.Status < 200 || hop.Status > 299 || !pluginjob.SameProbeOrigin(step.Url, hop.Url) {
		return ""
	}
	var values map[string]json.RawMessage
	var token string
	if json.Unmarshal(item.Body, &values) != nil || json.Unmarshal(values[step.ExtractTokenField], &token) != nil ||
		len(token) > 2048 || !probeToken.MatchString(token) {
		return ""
	}
	return token
}

func hasProbeHeaderControl(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl) || !utf8.ValidString(s)
}
