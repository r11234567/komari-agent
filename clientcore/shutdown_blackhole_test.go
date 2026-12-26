package clientcore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	agentv1connect "github.com/r11234567/komari-proto/gen/go/komari/agent/v1/agentv1connect"
	configv1connect "github.com/r11234567/komari-proto/gen/go/komari/config/v1/configv1connect"
	"github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	reportv1connect "github.com/r11234567/komari-proto/gen/go/komari/report/v1/reportv1connect"

	"github.com/komari-monitor/komari-agent/core/runtimeconfig"
)

func TestShutdownStopsWithinShortBudgetOnBlackholePanel(t *testing.T) {
	var hangingStop atomic.Bool
	release := make(chan struct{})
	defer close(release)

	mux := http.NewServeMux()
	mux.HandleFunc(agentv1connect.AgentEventServicePublishEventProcedure, func(w http.ResponseWriter, r *http.Request) {
		hangingStop.Store(true)
		<-release
	})
	mux.HandleFunc(configv1connect.ConfigServiceGetDesiredConfigProcedure, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc(reportv1connect.AgentReportServiceSubmitReportProcedure, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true}`))
	})
	mux.HandleFunc(metricsv1connect.MetricsServiceSubmitMetricsProcedure, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store, err := runtimeconfig.New(runtimeconfig.Snapshot{ReportInterval: 3 * time.Second}, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		endpoint: srv.URL,
		agentID:  "blackhole-agent",
		store:    store,
		events:   agentv1connect.NewAgentEventServiceClient(srv.Client(), srv.URL),
		config:   configv1connect.NewConfigServiceClient(srv.Client(), srv.URL),
		report:   reportv1connect.NewAgentReportServiceClient(srv.Client(), srv.URL),
		metrics:  metricsv1connect.NewMetricsServiceClient(srv.Client(), srv.URL),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- client.Run(ctx)
	}()

	time.Sleep(150 * time.Millisecond)
	shutdownAt := time.Now()
	cancel()

	select {
	case <-done:
		elapsed := time.Since(shutdownAt)
		if elapsed > 4*time.Second {
			t.Fatalf("Run() took too long to shut down against blackhole panel: %v (want <= 4s)", elapsed)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Run() hung past 6s during shutdown against blackhole panel")
	}
}

func TestWritePanelConnectedMarkerThrottles(t *testing.T) {
	dir := t.TempDir()
	runtimePath := filepath.Join(dir, "runtime-config.json")
	markerPath := filepath.Join(dir, panelConnectedMarkerFile)
	c := &Client{
		startupID: "startup-test",
		cfg:       &flags_pkg.Config{RuntimeStateFile: runtimePath},
	}

	c.writePanelConnectedMarker()
	info1, err := os.Stat(markerPath)
	if err != nil {
		t.Fatalf("expected initial marker write: %v", err)
	}
	firstData, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}

	// Second call immediately after must be throttled and leave the file untouched.
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	c.writePanelConnectedMarker()
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("expected throttled second call to skip write, err=%v", err)
	}

	// Once interval has elapsed, a fresh marker is written.
	c.lastConnectedMarkerAt.Store(time.Now().Add(-panelConnectedMarkerInterval - time.Second).UnixNano())
	c.writePanelConnectedMarker()
	info2, err := os.Stat(markerPath)
	if err != nil {
		t.Fatalf("expected marker write after interval elapsed: %v", err)
	}
	if len(firstData) == 0 || info2.ModTime().Before(info1.ModTime()) {
		t.Fatalf("unexpected marker metadata: first=%d bytes mod1=%v mod2=%v", len(firstData), info1.ModTime(), info2.ModTime())
	}
}

func TestPanelUpgradeReadinessReportPendingDetectsFixWithin15s(t *testing.T) {
	orig := observeUpgradeReadinessFn
	t.Cleanup(func() { observeUpgradeReadinessFn = orig })

	current := &reportv1.PanelUpgradeReadiness{Ready: false, Reason: "missing_timer"}
	checks := 0
	observeUpgradeReadinessFn = func(*flags_pkg.Config) *reportv1.PanelUpgradeReadiness {
		checks++
		return current
	}

	c := &Client{cfg: &flags_pkg.Config{}}
	// Before initial SubmitReport -> never triggers.
	if c.panelUpgradeReadinessReportPending() || checks != 0 {
		t.Fatalf("expected no check before initial report, checks=%d", checks)
	}

	// Simulate initial report with missing_timer.
	c.reportedUpgradeReadiness.Store(&reportv1.PanelUpgradeReadiness{Ready: false, Reason: "missing_timer"})
	c.lastReadinessCheckAt.Store(time.Now().UnixNano())
	if c.panelUpgradeReadinessReportPending() || checks != 0 {
		t.Fatalf("expected throttle within 15s window, checks=%d", checks)
	}

	// After 15s with no change -> checks once, returns false.
	c.lastReadinessCheckAt.Store(time.Now().Add(-readinessCheckIntervalNotReady - time.Second).UnixNano())
	if c.panelUpgradeReadinessReportPending() || checks != 1 {
		t.Fatalf("expected unchanged readiness to return false after 1 check, checks=%d", checks)
	}

	// After 15s when operator fixes timer -> returns true immediately.
	current = &reportv1.PanelUpgradeReadiness{Ready: true, Reason: "ok"}
	c.lastReadinessCheckAt.Store(time.Now().Add(-readinessCheckIntervalNotReady - time.Second).UnixNano())
	if !c.panelUpgradeReadinessReportPending() || checks != 2 {
		t.Fatalf("expected readiness flip to trigger immediate report, checks=%d", checks)
	}

	// Once ready, throttle extends to 60s.
	c.reportedUpgradeReadiness.Store(&reportv1.PanelUpgradeReadiness{Ready: true, Reason: "ok"})
	c.lastReadinessCheckAt.Store(time.Now().Add(-readinessCheckIntervalNotReady - time.Second).UnixNano())
	if c.panelUpgradeReadinessReportPending() || checks != 2 {
		t.Fatalf("expected ready state to honor 60s throttle, checks=%d", checks)
	}
	c.lastReadinessCheckAt.Store(time.Now().Add(-readinessCheckIntervalReady - time.Second).UnixNano())
	current = &reportv1.PanelUpgradeReadiness{Ready: false, Reason: "timer_inactive"}
	if !c.panelUpgradeReadinessReportPending() || checks != 3 {
		t.Fatalf("expected regression after 60s to trigger immediate report, checks=%d", checks)
	}
}
