package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/komari-monitor/komari-agent/internal/trafficwatch"
	"github.com/spf13/cobra"
)

func init() {
	var path string
	command := &cobra.Command{
		Use:   "traffic-anomaly",
		Short: "Run the opt-in local network traffic anomaly pilot",
		Args:  cobra.NoArgs,
		// The collector has its own operator-controlled configuration and
		// never loads the enrolled Agent's bootstrap files or credentials.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := trafficwatch.LoadConfig(path)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return trafficwatch.Run(ctx, cfg)
		},
	}
	command.Flags().StringVar(&path, "config-file", "/etc/komari/traffic-anomaly.json", "Local collector configuration")
	RootCmd.AddCommand(command)

	var stateDir, iface string
	var split bool
	var severeBytes uint64
	helper := &cobra.Command{
		Use: "traffic-managed-helper", Hidden: true, Args: cobra.NoArgs,
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			ready := os.NewFile(3, "collector-readiness")
			defer ready.Close()
			cfg, err := trafficwatch.ManagedConfig(stateDir, iface)
			if err != nil {
				_, _ = fmt.Fprintln(ready, "error interface_unavailable")
				return err
			}
			cfg.SplitRoute = split
			cfg.SevereBytes = severeBytes
			started := false
			err = trafficwatch.RunManaged(ctx, cfg, func(sampler, reason string) {
				started = true
				_, _ = fmt.Fprintln(ready, sampler, reason)
				_ = ready.Close()
			})
			if err != nil && !started {
				reason := "collector_start_failed"
				switch {
				case errors.Is(err, syscall.EWOULDBLOCK):
					reason = "collector_locked"
				case errors.Is(err, os.ErrPermission):
					reason = "collector_permission_denied"
				}
				_, _ = fmt.Fprintln(ready, "error", reason)
			}
			return err
		},
	}
	helper.Flags().StringVar(&stateDir, "state-dir", "", "Collector state directory")
	helper.Flags().StringVar(&iface, "interface", "", "Selected interface")
	helper.Flags().BoolVar(&split, "split-route", false, "Another address family has a different outlet")
	helper.Flags().Uint64Var(&severeBytes, "severe-bytes", 0, "Bytes per direction in two minutes")
	RootCmd.AddCommand(helper)
}
