package requestheaders

import (
	"context"
	"encoding/base64"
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
	base = standardPanelClient(base)
	if pin := AgentPinFile(id); pin != "" {
		return agenttransport.NewSameOriginClient(base, endpoint, pin, panelAccess())
	}
	if id.AgentPanelKey != "" {
		pin, err := base64.StdEncoding.Strict().DecodeString(id.AgentPanelKey)
		if err != nil {
			return nil, errors.New("invalid stored panel transport key")
		}
		return agenttransport.NewSameOriginClientWithKey(base, endpoint, pin, panelAccess())
	}
	return agenttransport.NewClient(base, endpoint, AgentCAFile(id))
}

// SharePanelHTTPClient wraps base (preserving its timeout and transport
// settings) so it reuses existing's live PQ session and singleflight state.
func SharePanelHTTPClient(existing, base *http.Client, endpoint string, id credentials.Identity) (*http.Client, error) {
	if id.Algorithm() != signatures.MLDSA65 {
		return base, nil
	}
	if existing != nil {
		if shared, err := agenttransport.CloneSameOriginClient(existing, standardPanelClient(base)); err == nil {
			return shared, nil
		}
	}
	return PanelHTTPClient(base, endpoint, id)
}

func FetchPanelKey(ctx context.Context, base *http.Client, endpoint, fingerprint string) ([]byte, error) {
	return agenttransport.FetchPanelKey(ctx, standardPanelClient(base), endpoint, fingerprint, panelAccess())
}

func DiscoverPanelKey(ctx context.Context, base *http.Client, endpoint string) ([]byte, string, error) {
	return agenttransport.DiscoverPanelKey(ctx, standardPanelClient(base), endpoint, panelAccess())
}

func standardPanelClient(base *http.Client) *http.Client {
	if base != nil {
		if streaming, ok := base.Transport.(*dnsresolver.SmartStreamTransport); ok {
			configured := *base
			configured.Transport = streaming.BaseTransport
			base = &configured
		}
	}
	return base
}

func panelAccess() http.Header {
	access := make(http.Header)
	if flags_pkg.GlobalConfig.CFAccessClientID != "" && flags_pkg.GlobalConfig.CFAccessClientSecret != "" {
		access.Set("Cf-Access-Client-Id", flags_pkg.GlobalConfig.CFAccessClientID)
		access.Set("Cf-Access-Client-Secret", flags_pkg.GlobalConfig.CFAccessClientSecret)
	}
	return access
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
