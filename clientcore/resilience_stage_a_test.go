package clientcore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/runtimeconfig"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/report/v1/reportv1connect"
)

type stubMetricsClient struct {
	metricsv1connect.MetricsServiceClient
	submit func(context.Context, *connect.Request[metricsv1.SubmitMetricsRequest]) (*connect.Response[metricsv1.SubmitMetricsResponse], error)
}

func (s stubMetricsClient) SubmitMetrics(ctx context.Context, req *connect.Request[metricsv1.SubmitMetricsRequest]) (*connect.Response[metricsv1.SubmitMetricsResponse], error) {
	return s.submit(ctx, req)
}

type stubReportClient struct {
	reportv1connect.AgentReportServiceClient
}

func (stubReportClient) SubmitReport(context.Context, *connect.Request[reportv1.SubmitReportRequest]) (*connect.Response[reportv1.SubmitReportResponse], error) {
	return connect.NewResponse(&reportv1.SubmitReportResponse{Accepted: true}), nil
}

func TestClampHintHonorsShortServerRetryAfter(t *testing.T) {
	withReconnectInterval(t, 10)
	if got := clampHint(2 * time.Second); got != 2*time.Second {
		t.Fatalf("clampHint(2s) with 10s baseInterval = %v, want 2s", got)
	}
	if got := clampHint(200 * time.Millisecond); got != time.Second {
		t.Fatalf("clampHint(200ms) = %v, want 1s floor", got)
	}
	if got := clampHint(time.Hour); got != retryServerHintCap {
		t.Fatalf("clampHint(1h) = %v, want %v cap", got, retryServerHintCap)
	}
}

func TestRestartDelayGentleFirstTwoAttempts(t *testing.T) {
	withReconnectInterval(t, 10)
	if d := RestartDelay(1); d < 1600*time.Millisecond || d > 2*time.Second {
		t.Fatalf("RestartDelay(1) = %v, want within [1.6s, 2s]", d)
	}
	if d := RestartDelay(2); d < 3200*time.Millisecond || d > 4*time.Second {
		t.Fatalf("RestartDelay(2) = %v, want within [3.2s, 4s]", d)
	}
	if d := RestartDelay(3); d < 8*time.Second || d > 10*time.Second {
		t.Fatalf("RestartDelay(3) = %v, want within [8s, 10s] (baseInterval)", d)
	}
}

func TestUnaryMetricLoopRidesOutTransient500WithoutTeardown(t *testing.T) {
	withReconnectInterval(t, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var calls atomic.Int32
	c := &Client{
		metrics: stubMetricsClient{
			submit: func(context.Context, *connect.Request[metricsv1.SubmitMetricsRequest]) (*connect.Response[metricsv1.SubmitMetricsResponse], error) {
				n := calls.Add(1)
				if n <= 3 {
					err := connect.NewError(connect.CodeInternal, errors.New("temporary 500"))
					err.Meta().Set("Retry-After", "1")
					return nil, err
				}
				cancel()
				return connect.NewResponse(&metricsv1.SubmitMetricsResponse{AcceptedSequence: uint64(n)}), nil
			},
		},
		report: stubReportClient{},
	}

	err := c.runUnaryMetricLoop(ctx)
	if err != nil {
		t.Fatalf("runUnaryMetricLoop tore down on transient 500s: %v", err)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("SubmitMetrics called %d times, want 4 (3 transient 500s + 1 recovery)", got)
	}
}

type fakeStreamMetricsHandler struct {
	metricsv1connect.UnimplementedMetricsServiceHandler
	streams atomic.Int32
}

func (f *fakeStreamMetricsHandler) StreamMetrics(_ context.Context, stream *connect.BidiStream[metricsv1.StreamMetricsRequest, metricsv1.StreamMetricsResponse]) error {
	f.streams.Add(1)
	for {
		msg, err := stream.Receive()
		if err != nil {
			return err
		}
		if err := stream.Send(&metricsv1.StreamMetricsResponse{AcceptedSequence: msg.GetBatch().GetSequence()}); err != nil {
			return err
		}
	}
}

type stubReportFuncClient struct {
	reportv1connect.AgentReportServiceClient
	submit func(context.Context, *connect.Request[reportv1.SubmitReportRequest]) (*connect.Response[reportv1.SubmitReportResponse], error)
}

func (s stubReportFuncClient) SubmitReport(ctx context.Context, req *connect.Request[reportv1.SubmitReportRequest]) (*connect.Response[reportv1.SubmitReportResponse], error) {
	return s.submit(ctx, req)
}

func TestMetricStreamRidesOutTransientSubmitReport503WithoutBreakingStream(t *testing.T) {
	withReconnectInterval(t, 1)
	prevStore := runtimeconfig.ActiveStoreForInspection()
	snap := runtimeconfig.Snapshot{ReportInterval: time.Second}
	testStore, err := runtimeconfig.New(snap, filepath.Join(t.TempDir(), "runtime.json"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeconfig.SetActive(testStore)
	t.Cleanup(func() { runtimeconfig.SetActive(prevStore) })

	origObserve := observeUpgradeReadinessFn
	observeUpgradeReadinessFn = func(*flags_pkg.Config) *reportv1.PanelUpgradeReadiness {
		return &reportv1.PanelUpgradeReadiness{Ready: true}
	}
	t.Cleanup(func() { observeUpgradeReadinessFn = origObserve })

	handler := &fakeStreamMetricsHandler{}
	path, h := metricsv1connect.NewMetricsServiceHandler(handler)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var reportCalls atomic.Int32
	var c *Client
	c = &Client{
		metrics: metricsv1connect.NewMetricsServiceClient(srv.Client(), srv.URL),
		report: stubReportFuncClient{
			submit: func(context.Context, *connect.Request[reportv1.SubmitReportRequest]) (*connect.Response[reportv1.SubmitReportResponse], error) {
				n := reportCalls.Add(1)
				if n <= 3 {
					// Keep readiness pending across retries so the test verifies reportRetryAfter pacing.
					c.lastReadinessCheckAt.Store(0)
					err := connect.NewError(connect.CodeUnavailable, errors.New("temporary 503"))
					err.Meta().Set("Retry-After", "1")
					return nil, err
				}
				cancel()
				return connect.NewResponse(&reportv1.SubmitReportResponse{Accepted: true}), nil
			},
		},
	}
	c.lastReadinessCheckAt.Store(0)
	c.reportedUpgradeReadiness.Store(&reportv1.PanelUpgradeReadiness{Ready: false})

	if err := c.runMetricStream(ctx); err != nil {
		t.Fatalf("runMetricStream returned unexpected error: %v", err)
	}
	if got := reportCalls.Load(); got != 4 {
		t.Fatalf("SubmitReport called %d times, want 4 (3 transient 503s + 1 recovery)", got)
	}
	if got := handler.streams.Load(); got != 1 {
		t.Fatalf("StreamMetrics opened %d times, want 1 (must not break healthy stream on transient 503)", got)
	}
}
