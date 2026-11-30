package trafficwatch

type programKey struct{ Workload, Comm string }
type programRow struct {
	Workload string  `json:"workload"`
	Comm     string  `json:"comm"`
	Bytes    Traffic `json:"bytes"`
}
type programSummary struct {
	Rows  []programRow `json:"rows,omitempty"`
	Other Traffic      `json:"other"`
	State string       `json:"state"`
}
