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
