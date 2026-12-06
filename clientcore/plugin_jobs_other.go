//go:build !linux

package clientcore

import (
	"context"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

func watchPluginCapabilities(context.Context, *hostops.Manifest, string) <-chan struct{} { return nil }

func (c *Client) executePluginJob(context.Context, *hostops.Trust, *pluginjobv1.PluginLease) *pluginjobv1.ReportPluginJobRequest {
	return &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED}
}
