//go:build linux

package rescue

import (
	"net"
	"strings"
	"testing"
)

func TestControlPlaneIsolationRulesAllowDNS(t *testing.T) {
	rules := controlPlaneIsolationRules([]net.IP{net.ParseIP("203.0.113.10")}, 443)
	for _, want := range []string{
		"udp dport 53 accept;",
		"tcp dport 53 accept;",
		"udp sport 53 ct state established accept;",
		"tcp sport 53 ct state established accept;",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing DNS rule %q in:\n%s", want, rules)
		}
	}
}
