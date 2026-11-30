package qgaaudit

import (
	"github.com/komari-monitor/komari-agent/core/hostops"
)

const ConsentPath = "/etc/komari/qga-audit-consent.json"

type Consent struct {
	Service string
	Node    string
}

func Consented(service, node string) bool {
	var c Consent
	return service != "" && node != "" && hostops.ReadJSON(ConsentPath, &c, true) == nil && c.Service == service && c.Node == node
}
