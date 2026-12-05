package pluginprobe

import (
	"strings"
	"testing"
)

func TestReadCPUExcludesGuestTicksAndRejectsInvalidCounters(t *testing.T) {
	result, err := ReadCPU(strings.NewReader("cpu 10 20 30 40 50 60 70 80 15 16\ncpu0 1 2 3 4 5 6 7 8\n"))
	if err != nil || result.Total != 360 || result.Steal != 80 {
		t.Fatalf("sample = %+v, error = %v", result, err)
	}
	for _, data := range []string{
		"", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2", "cpu 0 0 0 0 0 0 0 0",
		"cpu 1 2 3 4 5 6 7 -8", "cpu 18446744073709551615 1 0 0 0 0 0 0",
	} {
		if _, err := ReadCPU(strings.NewReader(data)); err == nil {
			t.Errorf("accepted invalid counters %q", data)
		}
	}
}
