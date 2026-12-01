package trafficwatch

import (
	"strconv"
	"testing"
)

func TestBoundLocalExchangeHour(t *testing.T) {
	var s exchangeSummary
	for i := range 64 {
		s.merge(exchangeSummary{TCP: "healthy", Unix: "unavailable", Rows: []exchangeRow{{exchangeKey{strconv.Itoa(i), "proxy.service", "tcp"}, uint64(i + 1)}}})
	}
	sum := s.Other
	for _, r := range s.Rows {
		sum += r.Bytes
	}
	if sum != 2080 || len(s.Rows) != 32 || s.TCP != "healthy" || s.Unix != "unavailable" {
		t.Fatal(s)
	}
}

func TestSystemExchangeTotalsBeforeClipping(t *testing.T) {
	input := exchangeSummary{TCP: "healthy", Unix: "healthy", System: &systemExchangeTotals{}}
	for i := range 40 {
		input.Rows = append(input.Rows, exchangeRow{exchangeKey{"proxy.service", strconv.Itoa(i), "tcp"}, 100})
	}
	for _, row := range []exchangeRow{
		{exchangeKey{"init.scope", "proxy.service", "unix"}, 7},
		{exchangeKey{"proxy.service", "dbus.service", "unix"}, 11},
		{exchangeKey{"init.scope", "dbus.service", "unix"}, 13},
	} {
		input.System.add(row.From, row.To, row.Bytes)
		input.Rows = append(input.Rows, row)
	}
	var hour exchangeSummary
	hour.merge(input)
	hour.merge(input)
	if len(hour.Rows) != 32 || hour.Other != 1662 || *hour.System != (systemExchangeTotals{External: Traffic{RX: 22, TX: 14}, Internal: 26}) {
		t.Fatalf("%+v / %+v", hour, hour.System)
	}
}
