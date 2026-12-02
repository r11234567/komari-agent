package monitoring

import "testing"

func TestWindowsTrafficSampleDoesNotUseAllZeroAdapterBaseline(t *testing.T) {
	if usableTrafficCounters("windows", 0, 0) {
		t.Fatal("a temporarily empty Windows adapter must wait for a baseline")
	}
	if !usableTrafficCounters("windows", 0, 512) || !usableTrafficCounters("windows", 512, 0) {
		t.Fatal("a working Windows adapter can have traffic in only one direction")
	}
	if !usableTrafficCounters("linux", 0, 0) {
		t.Fatal("a new Linux interface can start with zero counters")
	}
}
