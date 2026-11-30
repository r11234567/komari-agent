package trafficwatch

import (
	"cmp"
	"slices"
)

type exchangeKey struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Transport string `json:"transport"`
}
type exchangeRow struct {
	exchangeKey
	Bytes uint64 `json:"bytes"`
}
type exchangeSummary struct {
	Rows  []exchangeRow `json:"rows,omitempty"`
	Other uint64        `json:"other,omitempty"`
	TCP   string        `json:"tcp,omitempty"`
	Unix  string        `json:"unix,omitempty"`
}

func mergeDetailState(a, b string) string {
	if a == "" || a == b {
		return b
	}
	return "partial"
}
func (s *exchangeSummary) merge(v exchangeSummary) {
	s.TCP = mergeDetailState(s.TCP, v.TCP)
	s.Unix = mergeDetailState(s.Unix, v.Unix)
	s.Other += v.Other
	by := map[exchangeKey]uint64{}
	for _, r := range append(s.Rows, v.Rows...) {
		by[r.exchangeKey] += r.Bytes
	}
	s.Rows = nil
	for k, n := range by {
		s.Rows = append(s.Rows, exchangeRow{k, n})
	}
	slices.SortFunc(s.Rows, func(a, b exchangeRow) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Transport, b.Transport))
	})
	if len(s.Rows) > 32 {
		for _, r := range s.Rows[32:] {
			s.Other += r.Bytes
		}
		s.Rows = s.Rows[:32]
	}
}
