package pluginprobe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

type CPUCounters struct {
	Total uint64
	Steal uint64
}

// ReadCPU parses the aggregate line, excluding guest counters already accounted for by user and nice.
func ReadCPU(input io.Reader) (CPUCounters, error) {
	var result CPUCounters
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 512), 4096)
	if !scanner.Scan() {
		return result, errors.New("aggregate CPU counters unavailable")
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 9 || fields[0] != "cpu" {
		return result, errors.New("invalid aggregate CPU counters")
	}
	for i, field := range fields[1:9] {
		ticks, err := strconv.ParseUint(field, 10, 64)
		if err != nil || ticks > math.MaxUint64-result.Total {
			return CPUCounters{}, fmt.Errorf("invalid CPU counter at position %d", i+1)
		}
		result.Total += ticks
		if i == 7 {
			result.Steal = ticks
		}
	}
	if result.Total == 0 {
		return CPUCounters{}, errors.New("aggregate CPU counters are empty")
	}
	return result, nil
}
