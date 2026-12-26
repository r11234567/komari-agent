//go:build linux

package hostcmd

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/signatures"
)

func testPQMigrationFixture(t *testing.T) (*hostops.Manifest, *hostops.Trust, *hostops.Policy, string, pqMigration) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, keyID, err := credentials.GenerateKeypairFor(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	panelPub, _, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	panelKey := base64.StdEncoding.EncodeToString(panelPub)
	sum := sha256.Sum256(panelPub)
	panelKeyID := base64.RawURLEncoding.EncodeToString(sum[:16])

	id := credentials.Identity{
		AgentID:       "agent-pq-1",
		Endpoint:      "https://panel.example",
		KeyAlgorithm:  signatures.MLDSA65,
		PublicKey:     pub,
		PrivateKey:    priv,
		KeyID:         keyID,
		AccessToken:   "at",
		RefreshToken:  "rt",
		AgentPanelKey: panelKey,
		ControlPlaneKeys: []credentials.PinnedKey{{
			Algorithm: int32(signatures.MLDSA65),
			KeyID:     panelKeyID,
			Value:     panelKey,
		}},
	}
	m := &hostops.Manifest{ServiceName: "komari-agent"}
	old := &hostops.Trust{
		Version:     2,
		ServiceID:   "komari-agent",
		AgentID:     "agent-pq-1",
		ServiceUser: "komari",
		Endpoint:    "https://panel.example",
	}
	next := *old
	next.AgentPanelKey = panelKey
	next.PanelKeys = id.ControlPlaneKeys
	policy := &hostops.Policy{HelperInstalled: true}
	journal := filepath.Join(dir, "pq-migration.json")
	migration := pqMigration{
		Trust:         next,
		Identity:      id,
		RestartAgent:  true,
		RestartRescue: true,
	}
	return m, old, policy, journal, migration
}

func TestCompletePQMigrationRecoversServicesOnFailure(t *testing.T) {
	cases := []struct {
		name           string
		failEnrollment bool
		failTrust      bool
		failRestart    string
		wantRestarts   []string
	}{
		{
			name:           "write enrollment fails",
			failEnrollment: true,
			wantRestarts:   []string{"komari-agent.service", "komari-agent-rescue.service"},
		},
		{
			name:         "write trust fails",
			failTrust:    true,
			wantRestarts: []string{"komari-agent.service", "komari-agent-rescue.service"},
		},
		{
			name:         "agent restart fails recovers rescue",
			failRestart:  "komari-agent.service",
			wantRestarts: []string{"komari-agent.service", "komari-agent-rescue.service"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, old, policy, journal, migration := testPQMigrationFixture(t)
			var restarted []string
			sentinel := errors.New("injected failure")
			ops := pqMigrationOps{
				stopService: func(string) error { return nil },
				writeEnrollment: func(*hostops.Manifest, *syscall.Credential, *pqEnrollmentWrite) error {
					if tc.failEnrollment {
						return sentinel
					}
					return nil
				},
				writeTrust: func(string, *hostops.Trust) error {
					if tc.failTrust {
						return sentinel
					}
					return nil
				},
				restartService: func(unit string) error {
					restarted = append(restarted, unit)
					if unit == tc.failRestart {
						return sentinel
					}
					return nil
				},
				removeJournal:  func(string) error { return nil },
				syncJournalDir: func(string) error { return nil },
			}
			err := completePQMigrationWithOps(m, old, policy, &syscall.Credential{}, journal, migration, ops)
			if !errors.Is(err, sentinel) {
				t.Fatalf("expected sentinel error, got %v", err)
			}
			if !reflect.DeepEqual(restarted, tc.wantRestarts) {
				t.Fatalf("restarted = %v, want %v", restarted, tc.wantRestarts)
			}
		})
	}
}
