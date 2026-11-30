package hostcmd

import (
	"context"
	"github.com/komari-monitor/komari-agent/internal/qgaaudit"
	"os"
	"os/signal"
	"syscall"
)

func qgaServe() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return qgaaudit.Serve(ctx)
}
