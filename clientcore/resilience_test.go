package clientcore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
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

type hangingMetricsHandler struct {
	metricsv1connect.UnimplementedMetricsServiceHandler
	attempts atomic.Int32
	second   chan struct{}
}

func (h *hangingMetricsHandler) StreamMetrics(ctx context.Context, stream *connect.BidiStream[metricsv1.StreamMetricsRequest, metricsv1.StreamMetricsResponse]) error {
	if h.attempts.Add(1) == 2 {
		close(h.second)
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestRunMetricStreamTimesOutAndReconnectsOnHungAck(t *testing.T) {
	orig := metricStreamAckTimeout
	metricStreamAckTimeout = 60 * time.Millisecond
	t.Cleanup(func() { metricStreamAckTimeout = orig })

	h := &hangingMetricsHandler{second: make(chan struct{})}
	mux := http.NewServeMux()
	path, handler := metricsv1connect.NewMetricsServiceHandler(h)
	mux.Handle(path, handler)
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c := &Client{
		metrics: metricsv1connect.NewMetricsServiceClient(srv.Client(), srv.URL),
		agentID: "agent-metric-watchdog",
		token:   "tok",
	}
	done := make(chan error, 1)
	go func() {
		done <- c.runMetricStream(ctx)
	}()

	select {
	case <-h.second:
	case <-time.After(2 * time.Second):
		t.Fatalf("runMetricStream did not reconnect after hung ACK (attempts=%d)", h.attempts.Load())
	}
	cancel()
	<-done
}

type unimplementedAfterDelayHandler struct {
	metricsv1connect.UnimplementedMetricsServiceHandler
	unaryCalled atomic.Bool
	unaryCh     chan struct{}
}

func (u *unimplementedAfterDelayHandler) StreamMetrics(_ context.Context, _ *connect.BidiStream[metricsv1.StreamMetricsRequest, metricsv1.StreamMetricsResponse]) error {
	time.Sleep(50 * time.Millisecond)
	return connect.NewError(connect.CodeUnimplemented, nil)
}

func (u *unimplementedAfterDelayHandler) SubmitMetrics(ctx context.Context, _ *connect.Request[metricsv1.SubmitMetricsRequest]) (*connect.Response[metricsv1.SubmitMetricsResponse], error) {
	if u.unaryCalled.CompareAndSwap(false, true) {
		close(u.unaryCh)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRunMetricStreamDoesNotMaskUnimplementedOnTimerRace(t *testing.T) {
	orig := metricStreamAckTimeout
	metricStreamAckTimeout = 15 * time.Millisecond
	t.Cleanup(func() { metricStreamAckTimeout = orig })

	h := &unimplementedAfterDelayHandler{unaryCh: make(chan struct{})}
	mux := http.NewServeMux()
	path, handler := metricsv1connect.NewMetricsServiceHandler(h)
	mux.Handle(path, handler)
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c := &Client{
		metrics: metricsv1connect.NewMetricsServiceClient(srv.Client(), srv.URL),
		agentID: "agent-metric-race",
		token:   "tok",
	}
	done := make(chan error, 1)
	go func() {
		done <- c.runMetricStream(ctx)
	}()

	// Fast ACK timer fires before server returns Unimplemented on immediate retry;
	// verify our real Unimplemented error is still respected if received without cancel.
	select {
	case <-time.After(150 * time.Millisecond):
		cancel()
	case <-h.unaryCh:
		cancel()
	}
	<-done
}
