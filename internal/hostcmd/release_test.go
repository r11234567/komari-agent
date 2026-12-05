package hostcmd

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/signatures"
)

func testRelease(t *testing.T, key ed25519.PrivateKey, data []byte) hostops.ReleaseManifest {
	t.Helper()
	hash := sha256.Sum256(data)
	payload, err := json.Marshal(hostops.ReleasePayload{Schema: "komari.release.v1", Component: "komari-agent-rescue", Version: "ci-stage6", OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: hex.EncodeToString(hash[:])})
	if err != nil {
		t.Fatal(err)
	}
	return hostops.ReleaseManifest{Payload: payload, KeyID: "stage6", Signature: ed25519.Sign(key, payload)}
}

func TestPostQuantumReleaseBindsEveryComponent(t *testing.T) {
	public, private, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	trust := &hostops.Trust{AgentCAFile: "post-quantum", ReleaseKeys: []credentials.PinnedKey{{
		Algorithm: int32(signatures.MLDSA65), KeyID: "test-pq-publisher", Value: base64.StdEncoding.EncodeToString(public),
	}}}
	for _, component := range []string{"komari-agent", "komari-host", "komari-agent-rescue"} {
		t.Run(component, func(t *testing.T) {
			body := []byte(component)
			digest := sha256.Sum256(body)
			payload, err := json.Marshal(hostops.ReleasePayload{
				Schema: "komari.release.v1", Component: component, Version: "test-pq", OS: runtime.GOOS,
				Arch: runtime.GOARCH, SHA256: hex.EncodeToString(digest[:]),
			})
			if err != nil {
				t.Fatal(err)
			}
			signature, err := signatures.Sign(signatures.MLDSA65, private, payload)
			if err != nil {
				t.Fatal(err)
			}
			signed := hostops.ReleaseManifest{Payload: payload, KeyID: "test-pq-publisher", Signature: signature}
			verified, err := hostops.VerifyComponentRelease(trust, signed, body, component)
			if err != nil || verified.Version != "test-pq" {
				t.Fatalf("wrong release: %v, %v", verified, err)
			}
			if _, err := hostops.VerifyComponentRelease(&hostops.Trust{}, signed, body, component); err == nil {
				t.Fatal("classic Host trust accepted a new publisher without an independent pin")
			}
			if _, err := hostops.VerifyComponentReleaseWithPublisher(signatures.MLDSA65, trust.ReleaseKeys, signed, body, component); err != nil {
				t.Fatalf("migration publisher rejected a valid staged asset: %v", err)
			}
			if _, err := hostops.VerifyComponentRelease(trust, signed, body, "other-component"); err == nil {
				t.Fatal("accepted a manifest for another component")
			}
			if _, err := hostops.VerifyComponentRelease(trust, signed, []byte("modified"), component); err == nil {
				t.Fatal("accepted a modified artifact")
			}
			_, old, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			signed.Signature = ed25519.Sign(old, payload)
			if _, err := hostops.VerifyComponentRelease(trust, signed, body, component); err == nil {
				t.Fatal("accepted a classical publisher signature")
			}
		})
	}
}
