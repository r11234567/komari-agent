//go:build linux

package hostcmd

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSendPanelUpgradeStatusLogging(t *testing.T) {
	statusCode := http.StatusOK
	respBody := `{"status":"ok"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	var out bytes.Buffer
	sendPanelUpgradeStatus(context.Background(), srv.Client(), srv.URL+"/api/agent-upgrade/status", []byte(`{}`), "downloading", &out)
	if out.Len() != 0 {
		t.Fatalf("expected no warning on HTTP 200, got %q", out.String())
	}

	statusCode = http.StatusBadRequest
	respBody = `{"message":"invalid upgrade status payload"}`
	sendPanelUpgradeStatus(context.Background(), srv.Client(), srv.URL+"/api/agent-upgrade/status", []byte(`{}`), "downloading", &out)
	got := out.String()
	if !strings.Contains(got, "HTTP 400") || !strings.Contains(got, "invalid upgrade status payload") {
		t.Fatalf("expected HTTP 400 warning with body snippet, got %q", got)
	}

	out.Reset()
	srv.Close()
	sendPanelUpgradeStatus(context.Background(), srv.Client(), srv.URL+"/api/agent-upgrade/status", []byte(`{}`), "failed", &out)
	if !strings.Contains(out.String(), "failed to report upgrade status") {
		t.Fatalf("expected network error warning, got %q", out.String())
	}
}
