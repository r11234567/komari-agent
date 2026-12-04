//go:build ignore

// Called by release CI. The private key is read only from an environment secret
// and is never included in logs, arguments, artifacts or the generated manifest.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/signatures"
)

type publisherKey struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

// The private key is provisioned once, independently of release runs and node
// enrollment. Check it against the reviewed publisher public key before signing.
func loadSigningKey(encoded, id, publicPath string) ([]byte, error) {
	if encoded == "" {
		return nil, fmt.Errorf("repository secret KOMARI_RELEASE_SIGNING_KEY is not configured")
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("KOMARI_RELEASE_SIGNING_KEY must contain a base64 private key")
	}
	if id == "" {
		return nil, fmt.Errorf("repository variable KOMARI_RELEASE_SIGNING_KEY_ID is not configured")
	}
	b := []byte(os.Getenv("KOMARI_RELEASE_SIGNING_PUBLIC_JSON"))
	if len(b) == 0 {
		b, err = os.ReadFile(publicPath)
		if err != nil {
			return nil, fmt.Errorf("read publisher public key: %w", err)
		}
	}
	var publisher publisherKey
	if err := json.Unmarshal(b, &publisher); err != nil {
		return nil, fmt.Errorf("decode publisher public key: %w", err)
	}
	public, err := base64.StdEncoding.DecodeString(publisher.PublicKey)
	algorithm := signatures.PublicAlgorithm(public)
	if err != nil || publisher.KeyID != id || algorithm == 0 ||
		(algorithm == signatures.Ed25519 && publisher.Algorithm != "Ed25519") ||
		(algorithm == signatures.MLDSA65 && publisher.Algorithm != "ML-DSA-65") {
		return nil, fmt.Errorf("publisher public key metadata does not match the configured signing identity")
	}
	// Validate both halves, including keys with a correct public suffix but an
	// unrelated seed. Such malformed keys would otherwise emit invalid signatures.
	derived, err := signatures.Public(algorithm, key)
	if err != nil || !bytes.Equal(derived, public) {
		return nil, fmt.Errorf("release signing private key does not match the pinned publisher public key")
	}
	return key, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	checkOnly := len(os.Args) == 2 && os.Args[1] == "--check"
	if !checkOnly && len(os.Args) != 5 {
		return fmt.Errorf("usage: sign-helper-release.go --check | BINARY VERSION OS ARCH")
	}
	id := os.Getenv("KOMARI_RELEASE_SIGNING_KEY_ID")
	publicPath := os.Getenv("KOMARI_RELEASE_SIGNING_PUBLIC_FILE")
	if publicPath == "" {
		publicPath = "docs/release-signing-key.json"
	}
	key, err := loadSigningKey(os.Getenv("KOMARI_RELEASE_SIGNING_KEY"), id, publicPath)
	if err != nil {
		return err
	}
	defer clear(key)
	if checkOnly {
		fmt.Println("Publisher signing configuration matches the pinned public key:", id)
		return nil
	}
	for _, value := range os.Args[2:] {
		if value == "" {
			return fmt.Errorf("release version, OS and architecture must not be empty")
		}
	}
	osName, arch := os.Args[3], os.Args[4]
	suffix := "-" + osName + "-" + arch
	if osName == "windows" {
		suffix += ".exe"
	}
	name := filepath.Base(os.Args[1])
	var component string
	for _, candidate := range []string{"komari-agent", "komari-host", "komari-agent-rescue"} {
		if name == candidate+suffix {
			component = candidate
			break
		}
	}
	if component == "" {
		return fmt.Errorf("unexpected release asset name %q for %s/%s", name, osName, arch)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	hash := sha256.Sum256(b)
	p, err := json.Marshal(hostops.ReleasePayload{Schema: "komari.release.v1", Component: component, Version: os.Args[2], OS: osName, Arch: arch, SHA256: hex.EncodeToString(hash[:])})
	if err != nil {
		return err
	}
	algorithm := signatures.MLDSA65
	if len(key) == ed25519.PrivateKeySize {
		algorithm = signatures.Ed25519
	}
	signature, err := signatures.Sign(algorithm, key, p)
	if err != nil {
		return err
	}
	out, err := json.Marshal(hostops.ReleaseManifest{Payload: p, KeyID: id, Signature: signature})
	if err != nil {
		return err
	}
	return os.WriteFile(os.Args[1]+".release.json", append(out, '\n'), 0o644)
}
