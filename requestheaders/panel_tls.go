package requestheaders

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
)

// PanelHTTPClient enforces the enrollment's transport even after a restart.
func PanelHTTPClient(base *http.Client, endpoint string, id credentials.Identity) (*http.Client, error) {
	if id.Algorithm() != signatures.MLDSA65 {
		return base, nil
	}
	return agenttransport.NewClient(base, endpoint, AgentCAFile(id))
}

func AgentCAFile(id credentials.Identity) string {
	if path := os.Getenv(agenttransport.RootFileEnv); path != "" {
		if absolute, err := filepath.Abs(path); err == nil {
			return absolute
		}
		return path
	}
	return id.AgentCAFile
}
