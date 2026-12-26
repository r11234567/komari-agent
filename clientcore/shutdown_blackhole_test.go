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
