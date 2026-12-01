package qgaaudit

import (
	"testing"
	"time"
)

func TestReplayDoesNotSuppressLiveCoverageNotice(t *testing.T) {
	start := time.Unix(10000, 0)
	var limiter healthRateLimit
	if !limiter.allow(start, start.Add(-time.Minute), start) ||
		limiter.allow(start, start.Add(-time.Minute), start.Add(time.Second)) ||
		!limiter.allow(start, start.Add(time.Second), start.Add(time.Second)) ||
		limiter.allow(start, start.Add(2*time.Second), start.Add(2*time.Second)) ||
		!limiter.allow(start, start.Add(16*time.Minute), start.Add(16*time.Minute)) {
		t.Fatal("replayed and live messages must have independent cooldowns")
	}
}
