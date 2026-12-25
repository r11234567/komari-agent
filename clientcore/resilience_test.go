package clientcore

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestIsUnsupportedTreatsOnlyUnimplementedAsPermanent(t *testing.T) {
	if !isUnsupported(connect.NewError(connect.CodeUnimplemented, nil)) {
		t.Fatal("CodeUnimplemented must be treated as unsupported")
	}
	if isUnsupported(connect.NewError(connect.CodeNotFound, nil)) {
		t.Fatal("transient CodeNotFound must NOT be treated as permanently unsupported")
	}
}

func TestStreamWatchdogCancelsOnIdleAndExtendsOnTouch(t *testing.T) {
	ctx, touch, stop := streamWatchdog(t.Context(), 80*time.Millisecond)
	defer stop()

	// Touch before deadline keeps context alive.
	time.Sleep(45 * time.Millisecond)
	touch()
	time.Sleep(45 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("streamWatchdog cancelled even though touch() extended deadline")
	}

	// Silence past deadline cancels context.
	select {
	case <-ctx.Done():
	case <-time.After(250 * time.Millisecond):
		t.Fatal("streamWatchdog did not cancel after idle timeout")
	}
}

func TestTrafficSpoolHandlesNTPClockRollback(t *testing.T) {
	spool, closeSpool, err := openTrafficSpool(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSpool()

	t0 := time.Now().UTC().Truncate(time.Second)
	if err := spool.add(&metricsv1.TrafficSample{ObservedAt: timestamppb.New(t0)}); err != nil {
		t.Fatal(err)
	}
	// Simulate NTP step backwards by 2 minutes.
	rolled := &metricsv1.TrafficSample{ObservedAt: timestamppb.New(t0.Add(-2 * time.Minute))}
	if err := spool.add(rolled); err != nil {
		t.Fatalf("trafficSpool.add failed on NTP rollback: %v", err)
	}
	if !rolled.ObservedAt.AsTime().After(t0) {
		t.Fatalf("rolled-back sample timestamp did not advance monotonically: got %v <= %v", rolled.ObservedAt.AsTime(), t0)
	}
	if rolled.GapStartedAt == nil || !rolled.GapStartedAt.AsTime().Equal(t0) {
		t.Fatalf("expected gap marker at %v after >1m rollback, got %v", t0, rolled.GapStartedAt)
	}
}
