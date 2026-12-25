package requestheaders

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
)

func TestDPoPTransportSurfacesFatalRefreshError(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := credentials.Identity{
		AgentID:     "agent-1",
		AccessToken: "old-token",
		PrivateKey:  base64.StdEncoding.EncodeToString(priv),
	}
	errFatal := errors.New("credential permanently revoked")
	tr := &DPoPTransport{
		Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Status:     "401 Unauthorized",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("unauthorized")),
				Request:    r,
			}, nil
		}),
		Identity:          func() (credentials.Identity, bool) { return id, true },
		Token:             func() string { return id.AccessToken },
		On401:             func(context.Context, string) error { return errFatal },
		IsFatalRefreshErr: func(err error) bool { return errors.Is(err, errFatal) },
	}
	req, err := http.NewRequest(http.MethodPost, "https://panel.example/komari.example/Unary", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil || !errors.Is(err, errFatal) {
		t.Fatalf("expected fatal refresh error to propagate, got resp=%v err=%v", resp, err)
	}
}
