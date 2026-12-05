package requestheaders

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"

	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/dnsresolver"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
)

// PanelHTTPClient enforces the enrollment's transport even after a restart.
func PanelHTTPClient(base *http.Client, endpoint string, id credentials.Identity) (*http.Client, error) {
	if id.Algorithm() != signatures.MLDSA65 {
		return base, nil
	}
	if os.Getenv(agenttransport.PinFileEnv) != "" && os.Getenv(agenttransport.RootFileEnv) != "" {
		return nil, errors.New("set only one of KOMARI_AGENT_PQ_PIN_FILE and KOMARI_AGENT_PQ_CA")
	}
	if base != nil {
		if streaming, ok := base.Transport.(*dnsresolver.SmartStreamTransport); ok {
			configured := *base
			configured.Transport = streaming.BaseTransport
			base = &configured
		}
	}
	if pin := AgentPinFile(id); pin != "" {
		access := make(http.Header)
		if flags_pkg.GlobalConfig.CFAccessClientID != "" && flags_pkg.GlobalConfig.CFAccessClientSecret != "" {
			access.Set("Cf-Access-Client-Id", flags_pkg.GlobalConfig.CFAccessClientID)
			access.Set("Cf-Access-Client-Secret", flags_pkg.GlobalConfig.CFAccessClientSecret)
		}
		return agenttransport.NewSameOriginClient(base, endpoint, pin, access)
	}
	return agenttransport.NewClient(base, endpoint, AgentCAFile(id))
}

func AgentPinFile(id credentials.Identity) string {
	if path := os.Getenv(agenttransport.PinFileEnv); path != "" {
		if absolute, err := filepath.Abs(path); err == nil {
			return absolute
		}
		return path
	}
	return id.AgentPinFile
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
