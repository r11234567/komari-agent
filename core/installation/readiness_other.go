//go:build !linux

package installation

import (
	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/hostops"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
)

func observePanelUpgradeReadiness(_ *flags_pkg.Config, _ *hostops.Manifest) *reportv1.PanelUpgradeReadiness {
	return &reportv1.PanelUpgradeReadiness{
		Ready:  false,
		Reason: "non_linux",
	}
}
