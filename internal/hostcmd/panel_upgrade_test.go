package hostcmd

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
)

func signTestUpgradeIntent(t *testing.T, alg securityv1.SignatureAlgorithm, algName, keyID string, intent PanelUpgradeIntent) (PanelUpgradeIntent, []credentials.PinnedKey) {
	t.Helper()
	pub, priv, err := signatures.Generate(alg)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	intent.KeyID = keyID
	intent.Algorithm = algName
	msg, err := panelUpgradeSigningBytes(intent)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	sig, err := signatures.Sign(alg, priv, msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	intent.Signature = base64.StdEncoding.EncodeToString(sig)
	keys := []credentials.PinnedKey{{
		KeyID:     keyID,
		Algorithm: int32(alg),
		Value:     base64.StdEncoding.EncodeToString(pub),
	}}
	return intent, keys
}

func TestVerifyPanelUpgradeIntent(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	base := PanelUpgradeIntent{
		AgentID:       "agent-1",
		TargetVersion: "v2.4.11",
		Nonce:         "nonce-123",
		IssuedAt:      now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:     now.Add(time.Hour).Format(time.RFC3339),
	}

	t.Run("valid ML-DSA-65", func(t *testing.T) {
		intent, keys := signTestUpgradeIntent(t, signatures.MLDSA65, "ML-DSA-65", "pq-1", base)
		if err := verifyPanelUpgradeIntent(intent, "agent-1", keys, now); err != nil {
			t.Fatalf("expected valid intent, got %v", err)
		}
	})

	t.Run("valid Ed25519", func(t *testing.T) {
		intent, keys := signTestUpgradeIntent(t, signatures.Ed25519, "Ed25519", "ed-1", base)
		if err := verifyPanelUpgradeIntent(intent, "agent-1", keys, now); err != nil {
			t.Fatalf("expected valid intent, got %v", err)
		}
	})

	t.Run("wrong agent id rejected", func(t *testing.T) {
		intent, keys := signTestUpgradeIntent(t, signatures.Ed25519, "Ed25519", "ed-1", base)
		if err := verifyPanelUpgradeIntent(intent, "agent-2", keys, now); err == nil {
			t.Fatal("expected mismatch error")
		}
	})

	t.Run("expired rejected", func(t *testing.T) {
		intent, keys := signTestUpgradeIntent(t, signatures.Ed25519, "Ed25519", "ed-1", base)
		if err := verifyPanelUpgradeIntent(intent, "agent-1", keys, now.Add(2*time.Hour)); err == nil {
			t.Fatal("expected expired error")
		}
	})

	t.Run("tampered version rejected", func(t *testing.T) {
		intent, keys := signTestUpgradeIntent(t, signatures.Ed25519, "Ed25519", "ed-1", base)
		intent.TargetVersion = "v2.4.12"
		if err := verifyPanelUpgradeIntent(intent, "agent-1", keys, now); err == nil {
			t.Fatal("expected signature verification error")
		}
	})

	t.Run("invalid release tags rejected", func(t *testing.T) {
		for _, bad := range []string{"", "latest", ".", "v1..2", "v1/2"} {
			copyIntent := base
			copyIntent.TargetVersion = bad
			intent, keys := signTestUpgradeIntent(t, signatures.Ed25519, "Ed25519", "ed-1", copyIntent)
			if err := verifyPanelUpgradeIntent(intent, "agent-1", keys, now); err == nil {
				t.Fatalf("expected tag %q to be rejected", bad)
			}
		}
	})

	t.Run("expired key rejected", func(t *testing.T) {
		intent, keys := signTestUpgradeIntent(t, signatures.Ed25519, "Ed25519", "ed-1", base)
		past := now.Add(-time.Second)
		keys[0].NotAfter = &past
		if err := verifyPanelUpgradeIntent(intent, "agent-1", keys, now); err == nil {
			t.Fatal("expected expired key to be rejected")
		}
	})

	t.Run("version normalization", func(t *testing.T) {
		if normalizeUpgradeVersion("v2.4.11") != normalizeUpgradeVersion("2.4.11") {
			t.Fatal("expected normalized versions to match")
		}
	})
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v2.4.11", "v2.4.10", 1},
		{"v2.4.10", "v2.4.11", -1},
		{"v2.4.11", "2.4.11", 0},
		{"v2.5.0", "v2.4.99", 1},
		{"v2.4.11", "v2.4.11-rc.1", 1},
		{"v2.4.11-rc.2", "v2.4.11-rc.10", -1},
	}
	for _, tc := range cases {
		got, err := compareSemver(tc.a, tc.b)
		if err != nil {
			t.Fatalf("compareSemver(%q, %q) unexpected error: %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("compareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckPanelUpgradePolicy(t *testing.T) {
	t1 := "2026-12-23T06:00:00Z"
	t2 := "2026-12-23T06:05:00Z"
	t0 := "2026-12-23T05:55:00Z"

	applied := &appliedUpgradeRecord{
		Version:  "v2.4.10",
		Nonce:    "nonce-1",
		IssuedAt: t1,
	}

	t.Run("allows monotonic upgrade with newer issued_at", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.11",
			Nonce:         "nonce-2",
			IssuedAt:      t2,
		}, "v2.4.10", applied, false)
		if err != nil || skip {
			t.Fatalf("expected upgrade to proceed, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("skips same version", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.10",
			Nonce:         "nonce-2",
			IssuedAt:      t2,
		}, "v2.4.10", applied, false)
		if err != nil || !skip {
			t.Fatalf("expected same version to skip, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("rejects downgrade by default", func(t *testing.T) {
		_, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.9",
			Nonce:         "nonce-2",
			IssuedAt:      t2,
		}, "v2.4.10", applied, false)
		if err == nil {
			t.Fatal("expected downgrade to be rejected")
		}
	})

	t.Run("allows downgrade when explicitly permitted", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.9",
			Nonce:         "nonce-2",
			IssuedAt:      t2,
		}, "v2.4.10", applied, true)
		if err != nil || skip {
			t.Fatalf("expected explicit downgrade to proceed, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("skips replayed applied nonce", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.11",
			Nonce:         "nonce-1",
			IssuedAt:      t1,
		}, "v2.4.10", applied, false)
		if err != nil || !skip {
			t.Fatalf("expected duplicate nonce to skip, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("rejects older issued_at watermark with different nonce", func(t *testing.T) {
		_, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.11",
			Nonce:         "nonce-old",
			IssuedAt:      t0,
		}, "v2.4.10", applied, false)
		if err != nil {
			t.Fatalf("expected small backwards skew (5m) for newer semver to be allowed, got %v", err)
		}
		_, err = checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.11",
			Nonce:         "nonce-too-old",
			IssuedAt:      "2026-12-23T05:54:59Z",
		}, "v2.4.10", applied, false)
		if err == nil {
			t.Fatal("expected >5m stale issued_at watermark to be rejected")
		}
		_, err = checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.9",
			Nonce:         "nonce-old-down",
			IssuedAt:      t0,
		}, "v2.4.10", applied, true)
		if err == nil {
			t.Fatal("expected backwards skew for downgrade target to be rejected")
		}
	})

	t.Run("allows same-second issued_at with new nonce", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "v2.4.11",
			Nonce:         "nonce-same-second",
			IssuedAt:      t1,
		}, "v2.4.10", applied, false)
		if err != nil || skip {
			t.Fatalf("expected same-second new nonce to proceed, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("allows Snapshot and dev builds to upgrade to stable semver", func(t *testing.T) {
		for _, cur := range []string{"Snapshot-2612230953", "dev-abc1234"} {
			skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
				TargetVersion: "1.2.101",
				Nonce:         "nonce-snap",
				IssuedAt:      t2,
			}, cur, nil, false)
			if err != nil || skip {
				t.Fatalf("%s -> 1.2.101 expected allowed, got skip=%v err=%v", cur, skip, err)
			}
		}
	})

	t.Run("rejects stable semver to Snapshot without allow-downgrade", func(t *testing.T) {
		_, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612230953",
			Nonce:         "nonce-snap-down",
			IssuedAt:      t2,
		}, "1.2.101", nil, false)
		if err == nil {
			t.Fatal("expected stable -> Snapshot to be rejected without allowDowngrade")
		}
	})

	t.Run("allows monotonic Snapshot to newer Snapshot upgrade", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612231230",
			Nonce:         "nonce-snap-up",
			IssuedAt:      t2,
		}, "Snapshot-2612230953", nil, false)
		if err != nil || skip {
			t.Fatalf("expected newer snapshot upgrade to proceed, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("skips same Snapshot timestamp", func(t *testing.T) {
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612231230",
			Nonce:         "nonce-snap-same",
			IssuedAt:      t2,
		}, "Snapshot-2612231230", nil, false)
		if err != nil || !skip {
			t.Fatalf("expected same snapshot timestamp to skip, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("rejects Snapshot downgrade unless allow-downgrade is set", func(t *testing.T) {
		if _, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612230953",
			Nonce:         "nonce-snap-older",
			IssuedAt:      t2,
		}, "Snapshot-2612231230", nil, false); err == nil {
			t.Fatal("expected snapshot downgrade to be rejected without allowDowngrade")
		}
		skip, err := checkPanelUpgradePolicy(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612230953",
			Nonce:         "nonce-snap-older",
			IssuedAt:      t2,
		}, "Snapshot-2612231230", nil, true)
		if err != nil || skip {
			t.Fatalf("expected explicit snapshot downgrade to proceed, got skip=%v err=%v", skip, err)
		}
	})

	t.Run("compares stable build time against Snapshot timestamp", func(t *testing.T) {
		builtAt := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		// Newer snapshot is allowed automatically without allowDowngrade.
		skip, err := checkPanelUpgradePolicyWithBuildTime(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612290514",
			Nonce:         "nonce-stable-to-newer-snap",
			IssuedAt:      t2,
		}, "1.3.0", builtAt, nil, false)
		if err != nil || skip {
			t.Fatalf("1.3.0 (built %s) -> Snapshot-2612290514 expected allowed, got skip=%v err=%v", builtAt, skip, err)
		}
		// Older snapshot is rejected unless allowDowngrade is set.
		if _, err := checkPanelUpgradePolicyWithBuildTime(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612270514",
			Nonce:         "nonce-stable-to-older-snap",
			IssuedAt:      t2,
		}, "1.3.0", builtAt, nil, false); err == nil {
			t.Fatal("expected older snapshot to be rejected without allowDowngrade")
		}
		skip, err = checkPanelUpgradePolicyWithBuildTime(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612270514",
			Nonce:         "nonce-stable-to-older-snap",
			IssuedAt:      t2,
		}, "1.3.0", builtAt, nil, true)
		if err != nil || skip {
			t.Fatalf("expected explicit downgrade to older snapshot to proceed, got skip=%v err=%v", skip, err)
		}
		// Zero build time cannot verify ordering and preserves conservative refusal.
		if _, err := checkPanelUpgradePolicyWithBuildTime(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612290514",
			Nonce:         "nonce-stable-unknown-build-time",
			IssuedAt:      t2,
		}, "1.3.0", time.Time{}, nil, false); err == nil {
			t.Fatal("expected unknown build time stable -> Snapshot to be rejected without allowDowngrade")
		}
		skip, err = checkPanelUpgradePolicyWithBuildTime(PanelUpgradeIntent{
			TargetVersion: "Snapshot-2612290514",
			Nonce:         "nonce-stable-unknown-build-time",
			IssuedAt:      t2,
		}, "1.3.0", time.Time{}, nil, true)
		if err != nil || skip {
			t.Fatalf("expected allowDowngrade=true to override unknown build time, got skip=%v err=%v", skip, err)
		}
	})
}

func TestSignPanelUpgradeStatus(t *testing.T) {
	longMsg := strings.Repeat("x", maxUpgradeStatusMessage+50)
	for _, tc := range []struct {
		name string
		alg  securityv1.SignatureAlgorithm
		want string
	}{
		{"ML-DSA-65", signatures.MLDSA65, "ML-DSA-65"},
		{"Ed25519", signatures.Ed25519, "Ed25519"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv, err := signatures.Generate(tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signPanelUpgradeStatus(PanelUpgradeStatusReport{
				AgentID:       "agent-1",
				Nonce:         "nonce-1",
				TargetVersion: "1.2.101",
				Phase:         "failed",
				Message:       longMsg,
				ReportedAt:    "2026-12-23T12:00:00Z",
			}, tc.alg, priv)
			if err != nil {
				t.Fatal(err)
			}
			if signed.Algorithm != tc.want {
				t.Fatalf("algorithm = %q, want %q", signed.Algorithm, tc.want)
			}
			if len(signed.Message) != maxUpgradeStatusMessage {
				t.Fatalf("message len = %d, want %d", len(signed.Message), maxUpgradeStatusMessage)
			}
			payload, err := panelUpgradeStatusSigningBytes(signed)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := base64.StdEncoding.DecodeString(signed.Signature)
			if err != nil {
				t.Fatal(err)
			}
			if !signatures.Verify(tc.alg, pub, payload, sig) {
				t.Fatal("expected signed upgrade status to verify")
			}
		})
	}
}

func TestShouldSkipTerminalUpgrade(t *testing.T) {
	intent := PanelUpgradeIntent{Nonce: "nonce-fail-1", TargetVersion: "v2.6.0"}
	if shouldSkipTerminalUpgrade(intent, nil, false) {
		t.Fatal("expected nil terminal record not to skip")
	}
	for _, phase := range []string{"failed", "rolled_back"} {
		rec := &terminalUpgradeRecord{Nonce: "nonce-fail-1", TargetVersion: "v2.6.0", Phase: phase}
		if !shouldSkipTerminalUpgrade(intent, rec, false) {
			t.Fatalf("expected same nonce with terminal phase %q to skip", phase)
		}
		if shouldSkipTerminalUpgrade(intent, rec, true) {
			t.Fatalf("expected allowDowngrade=true to override terminal phase %q", phase)
		}
		newIntent := PanelUpgradeIntent{Nonce: "nonce-retry-2", TargetVersion: "v2.6.0"}
		if shouldSkipTerminalUpgrade(newIntent, rec, false) {
			t.Fatalf("expected new nonce to retry even after terminal phase %q", phase)
		}
	}
	nonTerminal := &terminalUpgradeRecord{Nonce: "nonce-fail-1", TargetVersion: "v2.6.0", Phase: "downloading"}
	if shouldSkipTerminalUpgrade(intent, nonTerminal, false) {
		t.Fatal("expected non-terminal phase not to skip")
	}
}
