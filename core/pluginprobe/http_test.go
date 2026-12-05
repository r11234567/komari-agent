package pluginprobe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
)

type probeTestTransport func(*http.Request) (*http.Response, error)

func (f probeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProbeBlocksSpecialAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.2", "169.254.169.254",
		"100.100.100.200", "168.63.129.16", "::1", "::ffff:127.0.0.1", "fe80::1", "fd00:ec2::254", "64:ff9b::a00:1"} {
		if PublicProbeIP(netip.MustParseAddr(address)) {
			t.Errorf("accepted special address %s", address)
		}
	}
	for _, address := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !PublicProbeIP(netip.MustParseAddr(address)) {
			t.Errorf("rejected public address %s", address)
		}
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "100.100.100.200"} {
		if conn, err := dialPublicProbe(t.Context(), 4, host+":80"); err != errProbePolicy {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("unexpected dial result for %s: %v", host, err)
		}
	}
}

func TestProbeRejectsLocalPublicAddressesInEitherFamily(t *testing.T) {
	local := map[netip.Addr]bool{
		netip.MustParseAddr("8.8.4.4"):              true,
		netip.MustParseAddr("2001:4860:4860::8844"): true,
	}
	for _, test := range []struct {
		family uint32
		remote string
		local  string
	}{
		{4, "1.1.1.1", "::ffff:8.8.4.4"},
		{6, "2606:4700:4700::1111", "2001:4860:4860::8844"},
	} {
		remote, self := netip.MustParseAddr(test.remote), netip.MustParseAddr(test.local)
		if err := checkProbeDestinations([]netip.Addr{remote}, test.family, local); err != nil {
			t.Fatalf("public remote address: %v", err)
		}
		if err := checkProbeDestinations([]netip.Addr{remote, self}, test.family, local); err != errProbePolicy {
			t.Fatalf("address set containing a local interface was not rejected: %v", err)
		}
	}
}

func TestProbeHTTPBatchSessionsAndPolicy(t *testing.T) {
	steps := []*pluginjobv1.HttpProbeStep{
		{Id: "source", Url: "https://test.example/auth", Method: "GET", IpFamily: 4, Session: "probe", ExtractTokenField: "token"},
		{Id: "next", Url: "https://test.example/data", Method: "GET", IpFamily: 4, Session: "probe", BearerFromStep: "source", MaxRedirects: 2},
		{Id: "isolated", Url: "https://test.example/isolated", Method: "GET", IpFamily: 6},
	}
	response := func(status int, body string, headers http.Header) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: headers}
	}
	noUnexpected := sync.Mutex{}
	var unexpected []string
	record := func(message string) {
		noUnexpected.Lock()
		defer noUnexpected.Unlock()
		unexpected = append(unexpected, message)
	}
	result := runHTTPProbe(t.Context(), &pluginjobv1.HttpProbeRequest{Steps: steps}, func(family uint32) http.RoundTripper {
		return probeTestTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/auth":
				return response(200, `{"token":"opaque-token"}`, http.Header{"Set-Cookie": {"sid=opaque-cookie; Path=/; Secure"}}), nil
			case "/data":
				if family != 4 || r.Header.Get("Authorization") != "Bearer opaque-token" || r.Header.Get("Cookie") != "sid=opaque-cookie" {
					record("session did not preserve bearer and cookie")
				}
				return response(302, "", http.Header{"Location": {"https://other.example/data"}}), nil
			case "/isolated":
				if family != 6 || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
					record("independent address family or credential scope lost")
				}
				return response(403, strings.Repeat("a", pluginjob.MaxHTTPBody+1), nil), nil
			default:
				record("unexpected redirect target")
				return response(500, "", nil), nil
			}
		})
	})
	if len(unexpected) != 0 {
		t.Fatal(unexpected)
	}
	if len(result.Items[0].Body) != 0 || result.Items[1].Error != "policy" || len(result.Items[1].Hops) != 1 ||
		result.Items[2].Hops[0].Status != 403 || !result.Items[2].Truncated {
		t.Fatalf("unexpected results: %v", result)
	}
}

func TestProbeHTTPBatchCountsRedirectsAndBoundsConcurrency(t *testing.T) {
	for _, size := range []int{32, 64} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			request := &pluginjobv1.HttpProbeRequest{}
			for i := range size {
				request.Steps = append(request.Steps, &pluginjobv1.HttpProbeStep{
					Id: fmt.Sprintf("step%d", i), Url: "https://test.example/start", Method: "GET", IpFamily: 4, MaxRedirects: 1,
				})
			}
			var count, concurrent, peak atomic.Int32
			result := runHTTPProbe(t.Context(), request, func(uint32) http.RoundTripper {
				return probeTestTransport(func(r *http.Request) (*http.Response, error) {
					count.Add(1)
					active := concurrent.Add(1)
					defer concurrent.Add(-1)
					for old := peak.Load(); old < active && !peak.CompareAndSwap(old, active); old = peak.Load() {
					}
					time.Sleep(time.Millisecond)
					if r.URL.Path == "/start" {
						return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"/end#step%201"}}, Body: http.NoBody}, nil
					}
					if r.URL.Path != "/end" || r.URL.Fragment != "" {
						t.Errorf("unexpected redirect request: %s", r.URL)
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", pluginjob.MaxHTTPBody)))}, nil
				})
			})
			if count.Load() != 64 || peak.Load() > 4 || len(result.Items) != size || proto.Size(result) > pluginjob.MaxHTTPResult {
				t.Fatalf("count=%d peak=%d results=%d body=%d", count.Load(), peak.Load(), len(result.Items), proto.Size(result))
			}
			exhausted := 0
			for _, item := range result.Items {
				if item.Error == "budget" {
					exhausted++
				}
			}
			if (size == 64) != (exhausted > 0) {
				t.Fatalf("size=%d exhausted=%d", size, exhausted)
			}
		})
	}
}

func TestProbeHTTPBatchCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result := runHTTPProbe(ctx, &pluginjobv1.HttpProbeRequest{Steps: []*pluginjobv1.HttpProbeStep{
		{Id: "cancelled", Url: "https://test.example", Method: "GET", IpFamily: 4},
	}}, func(uint32) http.RoundTripper {
		return probeTestTransport(func(_ *http.Request) (*http.Response, error) {
			t.Error("cancelled batch attempted a request")
			return nil, context.Canceled
		})
	})
	if result.Items[0].Error != "timeout" {
		t.Fatalf("unexpected cancelled result: %v", result)
	}
}
