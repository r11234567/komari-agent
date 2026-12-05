package pluginprobe

import (
	"strings"
	"testing"
	"time"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

func TestIPQAAlertWindowSkipsMalformedLinesAndUsesNodeTime(t *testing.T) {
	zone := time.FixedZone("UTC+8", 8*3600)
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, zone)
	valid := "2026-12-01 10:00:00|ipv4|changed"
	lines := []string{
		"2026-12-01 09:00:00|ipv4|" + strings.Repeat("x", 8192),
		"2026-12-01 10:00:00|incomplete",
		"2026-12-01 10:00:00|ipv4|\x00",
		"2026-12-01 10:00:00|ipv4|\xff",
		valid + "\r",
	}
	got, err := filterIPQAAlerts([]byte(strings.Join(lines, "\n")), true,
		&pluginjobv1.IpqaAlertWindow{StartEpoch: at.Unix(), EndEpoch: at.Unix()}, zone)
	if err != nil || len(got.GetAlerts()) != 1 || got.Alerts[0].Epoch != at.Unix() || got.Alerts[0].Line != valid {
		t.Fatalf("filtered alerts = %v, %v", got, err)
	}
}
