package trafficwatch

import (
	"cmp"
	"slices"
)

type containerKey struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	Peer string `json:"peer,omitempty"`
}
type containerRow struct {
	containerKey
	Name  string  `json:"name,omitempty"`
	Bytes Traffic `json:"bytes"`
}
type containerSummary struct {
	Rows  []containerRow `json:"rows,omitempty"`
	Other Traffic        `json:"other"`
	State string         `json:"state,omitempty"`
}

func (s *containerSummary) merge(v containerSummary) {
	s.State = mergeDetailState(s.State, v.State)
	s.Other = s.Other.add(v.Other)
	by := map[containerKey]containerRow{}
	for _, r := range append(s.Rows, v.Rows...) {
		r.Bytes = r.Bytes.add(by[r.containerKey].Bytes)
		by[r.containerKey] = r
	}
	s.Rows = nil
	for _, r := range by {
		s.Rows = append(s.Rows, r)
	}
	slices.SortFunc(s.Rows, func(a, b containerRow) int {
		return cmp.Or(cmp.Compare(b.Bytes.RX+b.Bytes.TX, a.Bytes.RX+a.Bytes.TX), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Peer, b.Peer))
	})
	if len(s.Rows) > 32 {
		for _, r := range s.Rows[32:] {
			s.Other = s.Other.add(r.Bytes)
		}
		s.Rows = s.Rows[:32]
	}
}
