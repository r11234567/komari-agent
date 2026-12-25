package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
)

func TestReplayGuardBackupFallbackAndCrossInstanceReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces.json")
	g1 := NewReplayGuard(path)
	g2 := NewReplayGuard(path)
	exp := time.Now().Add(10 * time.Minute)

	// Consume nonce-1 via g1, nonce-2 via g2, then verify g1 sees nonce-2 and preserves both on write.
	if err := g1.Consume("nonce-1", exp); err != nil {
		t.Fatal(err)
	}
	if err := g2.Consume("nonce-2", exp); err != nil {
		t.Fatal(err)
	}
	if !g1.Seen("nonce-2") {
		t.Fatal("g1 did not reload nonce-2 written by sibling ReplayGuard")
	}
	if err := g1.Consume("nonce-3", exp); err != nil {
		t.Fatal(err)
	}
	if !g2.Seen("nonce-1") || !g2.Seen("nonce-2") || !g2.Seen("nonce-3") {
		t.Fatal("sibling ReplayGuard lost previously consumed nonces")
	}

	// Corrupt primary nonces.json; must recover from .bak (which has nonce-1 and nonce-2).
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	g3 := NewReplayGuard(path)
	if !g3.Seen("nonce-1") || !g3.Seen("nonce-2") {
		t.Fatal("ReplayGuard did not recover consumed nonces from .bak")
	}

	// Corrupt both primary and .bak; must stay fail-closed.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	g4 := NewReplayGuard(path)
	if err := g4.Consume("nonce-4", exp); err == nil {
		t.Fatal("ReplayGuard must fail closed when both primary and backup are corrupt")
	}
}

func TestReplayGuardSameTickReplaceAndMissingPrimaryRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces.json")
	g1 := NewReplayGuard(path)
	g2 := NewReplayGuard(path)
	exp := time.Now().Add(10 * time.Minute)

	// Same-size, same-tick atomic replace via sibling ReplayGuard must reload via os.SameFile.
	if err := g1.Consume("nonce-aaaa", exp); err != nil {
		t.Fatal(err)
	}
	if err := g2.Consume("nonce-bbbb", exp); err != nil {
		t.Fatal(err)
	}
	if !g1.Seen("nonce-bbbb") {
		t.Fatal("g1 did not detect atomic replace of nonces.json for same-tick/same-size write")
	}
	if err := g1.Consume("nonce-bbbb", exp); err == nil {
		t.Fatal("g1 must reject nonce-bbbb already consumed by sibling ReplayGuard")
	}

	// Delete primary while valid .bak exists (contains nonce-aaaa from before nonce-bbbb write).
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	g3 := NewReplayGuard(path)
	if !g3.Seen("nonce-aaaa") {
		t.Fatal("fresh ReplayGuard did not recover backed-up nonce-aaaa when primary was deleted")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected nonces.json to be healed from .bak: %v", err)
	}

	// Delete primary and corrupt .bak; must fail closed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	g4 := NewReplayGuard(path)
	if err := g4.Consume("nonce-cccc", exp); err == nil {
		t.Fatal("ReplayGuard must fail closed when primary is deleted and backup is corrupt")
	}
}

func TestReplayGuardRecoversFromUnreadablePrimary(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0000 permission test requires non-root POSIX user")
	}
	path := filepath.Join(t.TempDir(), "nonces.json")
	g1 := NewReplayGuard(path)
	exp := time.Now().Add(10 * time.Minute)
	if err := g1.Consume("nonce-1", exp); err != nil {
		t.Fatal(err)
	}
	if err := g1.Consume("nonce-2", exp); err != nil {
		t.Fatal(err)
	}
	// Make primary unreadable (EACCES); valid .bak contains nonce-1.
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	g2 := NewReplayGuard(path)
	if !g2.Seen("nonce-1") {
		t.Fatal("ReplayGuard did not recover from .bak when primary returned permission error")
	}
}

func TestVerifyEnvelopeSignaturesAllowsClockSkew(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	notBefore := now.Add(90 * time.Second)
	id := credentials.Identity{
		AgentID: "agent-1",
		ControlPlaneKeys: []credentials.PinnedKey{{
			KeyID:     "k1",
			Algorithm: int32(securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519),
			Value:     base64.StdEncoding.EncodeToString(pub),
			NotBefore: notBefore,
		}},
		PolicyAlgorithms: []int32{int32(securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519)},
	}
	payload := []byte(`{"hello":"world"}`)
	env := &securityv1.SignedEnvelope{
		Payload: payload,
		Signatures: []*securityv1.Signature{{
			KeyId:     "k1",
			Algorithm: securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			Value:     ed25519.Sign(priv, payload),
		}},
	}
	v := New(id, nil)
	v.nowFunc = func() time.Time { return now }
	if _, err := v.VerifyEnvelopeSignatures(env); err != nil {
		t.Fatalf("expected 90s NotBefore skew to be accepted by VerifyEnvelopeSignatures: %v", err)
	}

	// Expired NotAfter must still be rejected immediately (no grace window).
	expiredAt := now.Add(-time.Second)
	id.ControlPlaneKeys[0].NotBefore = time.Time{}
	id.ControlPlaneKeys[0].NotAfter = &expiredAt
	vStrict := New(id, nil)
	vStrict.nowFunc = func() time.Time { return now }
	if _, err := vStrict.VerifyEnvelopeSignatures(env); err == nil {
		t.Fatal("VerifyEnvelopeSignatures must reject expired NotAfter immediately")
	}
}
