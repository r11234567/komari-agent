package clientcore

import (
	"context"
	"errors"
	"testing"

	"github.com/komari-monitor/komari-agent/core/hostops"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
)

func TestHostAppliedNilGuards(t *testing.T) {
	var nilClient *Client
	if err := nilClient.validateSavedHostObservation(nil); !errors.Is(err, errSavedHostObservationInvalid) {
		t.Fatalf("nilClient.validateSavedHostObservation = %v, want errSavedHostObservationInvalid", err)
	}
	if err := nilClient.validatePersistedPrivileged(); err != nil {
		t.Fatalf("nilClient.validatePersistedPrivileged = %v", err)
	}
	if _, err := nilClient.checkedHostOperation(context.Background(), nil); err == nil {
		t.Fatal("expected error from nilClient.checkedHostOperation")
	}
	if err := nilClient.reconcileHostRecord(context.Background()); err != nil {
		t.Fatalf("nilClient.reconcileHostRecord = %v", err)
	}

	partial := &Client{
		hostManifest: &hostops.Manifest{ServiceName: "komari-agent"},
		hostTrust:    &hostops.Trust{},
	}
	if err := partial.validateSavedHostObservation(nil); !errors.Is(err, errSavedHostObservationInvalid) {
		t.Fatalf("partial.validateSavedHostObservation(nil) = %v", err)
	}
	if _, err := partial.checkedHostOperation(context.Background(), &configv1.PrivilegedRevision{}); err == nil {
		t.Fatal("expected error when host client is nil")
	}
	if err := partial.reconcileHostRecord(context.Background()); err != nil {
		t.Fatalf("partial.reconcileHostRecord = %v", err)
	}
}
