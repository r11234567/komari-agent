package hostops

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
)

//go:embed release-signing-key-pq.json
var officialPQPublisherJSON []byte

func OfficialPQPublisher() credentials.PinnedKey {
	var metadata struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(officialPQPublisherJSON, &metadata); err != nil {
		panic(err)
	}
	return credentials.PinnedKey{Algorithm: int32(signatures.MLDSA65), KeyID: metadata.KeyID, Value: metadata.PublicKey}
}

// ReleaseManifest is detached from the panel approval. The publisher signs
// canonical payload bytes, not a file name or a user-provided download URL.
type ReleaseManifest struct {
	Payload   []byte `json:"payload"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}
type ReleasePayload struct {
	Schema    string `json:"schema"`
	Component string `json:"component"`
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	SHA256    string `json:"sha256"`
}

func VerifyRelease(t *Trust, m ReleaseManifest, binary []byte) (ReleasePayload, error) {
	return VerifyComponentRelease(t, m, binary, "komari-agent-rescue")
}

func (t Trust) ReleaseAlgorithm() securityv1.SignatureAlgorithm {
	if len(t.ReleaseKeys) == 0 {
		return t.Identity().Algorithm()
	}
	return securityv1.SignatureAlgorithm(t.ReleaseKeys[0].Algorithm)
}

func VerifyComponentRelease(t *Trust, m ReleaseManifest, binary []byte, component string) (ReleasePayload, error) {
	return VerifyComponentReleaseWithPublisher(t.ReleaseAlgorithm(), t.ReleaseKeys, m, binary, component)
}

// VerifyComponentReleaseWithPublisher allows the privileged installer to check
// a new publisher independently of the node's current transport profile.
func VerifyComponentReleaseWithPublisher(algorithm securityv1.SignatureAlgorithm, keys []credentials.PinnedKey, m ReleaseManifest, binary []byte, component string) (ReleasePayload, error) {
	hash := sha256.Sum256(binary)
	return VerifyComponentReleaseDigestWithPublisher(algorithm, keys, m, hex.EncodeToString(hash[:]), component)
}

// VerifyComponentReleaseDigestWithPublisher verifies a signed release manifest
// against a pre-computed lowercase hex SHA-256 digest without requiring the full
// binary to reside in memory.
func VerifyComponentReleaseDigestWithPublisher(algorithm securityv1.SignatureAlgorithm, keys []credentials.PinnedKey, m ReleaseManifest, sha256Hex, component string) (ReleasePayload, error) {
	var p ReleasePayload
	ok := false
	now := time.Now()
	for _, k := range keys {
		key, err := base64.StdEncoding.DecodeString(k.Value)
		if err == nil && k.Algorithm == int32(algorithm) && k.KeyID == m.KeyID && !k.NotBefore.After(now) && (k.NotAfter == nil || now.Before(*k.NotAfter)) && signatures.Verify(algorithm, key, m.Payload, m.Signature) {
			ok = true
		}
	}
	if !ok {
		return p, errors.New("helper release signature is not trusted")
	}
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return p, err
	}
	canonical, err := json.Marshal(p)
	if err != nil || string(canonical) != string(m.Payload) || p.Schema != "komari.release.v1" || p.Component != component || p.Version == "" || p.OS != runtime.GOOS || p.Arch != runtime.GOARCH {
		return p, errors.New("helper release platform, component or canonical schema mismatch")
	}
	if p.SHA256 != sha256Hex {
		return p, errors.New("helper release SHA-256 mismatch")
	}
	return p, nil
}
