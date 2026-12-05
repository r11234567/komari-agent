//go:build ignore

// Called by release CI. The private key is read only from an environment secret
// and is never included in logs, arguments, artifacts or the generated manifest.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/komari-monitor/komari-agent/core/hostops"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
)

type publisherKey struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

type signingProfile struct {
	env       string
	algorithm securityv1.SignatureAlgorithm
	name      string
	manifest  string
	public    string
}

var classic = signingProfile{"KOMARI_RELEASE_SIGNING", signatures.Ed25519, "Ed25519", ".release.json", "release-signing-key.json"}
var pq = signingProfile{"KOMARI_RELEASE_PQ_SIGNING", signatures.MLDSA65, "ML-DSA-65", ".release.pq.json", "release-signing-key-pq.json"}

// The private key is provisioned once, independently of release runs and node
// enrollment. Check it against the reviewed publisher public key before signing.
func (p signingProfile) loadKey() ([]byte, publisherKey, error) {
	var publisher publisherKey
	encoded, id := os.Getenv(p.env+"_KEY"), os.Getenv(p.env+"_KEY_ID")
	if encoded == "" {
		return nil, publisher, fmt.Errorf("repository secret %s_KEY is not configured", p.env)
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, publisher, fmt.Errorf("%s_KEY must contain a base64 private key", p.env)
	}
	valid := false
	defer func() {
		if !valid {
			clear(key)
		}
	}()
	if id == "" {
		return nil, publisher, fmt.Errorf("repository variable %s_KEY_ID is not configured", p.env)
	}
	b := []byte(os.Getenv(p.env + "_PUBLIC_JSON"))
	if len(b) == 0 {
		if p.algorithm != signatures.Ed25519 {
			return nil, publisher, fmt.Errorf("repository variable %s_PUBLIC_JSON is not configured", p.env)
		}
		publicPath := os.Getenv(p.env + "_PUBLIC_FILE")
		if publicPath == "" {
			publicPath = "docs/" + p.public
		}
		b, err = os.ReadFile(publicPath)
		if err != nil {
			return nil, publisher, fmt.Errorf("read publisher public key: %w", err)
		}
	}
	if err := json.Unmarshal(b, &publisher); err != nil {
		return nil, publisher, fmt.Errorf("decode publisher public key: %w", err)
	}
	public, err := base64.StdEncoding.DecodeString(publisher.PublicKey)
	if err != nil || publisher.KeyID != id || publisher.Algorithm != p.name || signatures.PublicAlgorithm(public) != p.algorithm {
		return nil, publisher, fmt.Errorf("%s publisher metadata does not match the configured signing identity", p.name)
	}
	if p.algorithm == signatures.MLDSA65 && os.Getenv("GITHUB_REPOSITORY") == "r11234567/komari-agent" {
		builtIn := hostops.OfficialPQPublisher()
		if publisher.KeyID != builtIn.KeyID || publisher.PublicKey != builtIn.Value {
			return nil, publisher, fmt.Errorf("official ML-DSA-65 release key must match the installer and Host trust")
		}
	}
	// Validate both halves, including keys with a correct public suffix but an
	// unrelated seed. Such malformed keys would otherwise emit invalid signatures.
	derived, err := signatures.Public(p.algorithm, key)
	if err != nil || !bytes.Equal(derived, public) {
		return nil, publisher, fmt.Errorf("%s release signing private key does not match the pinned publisher public key", p.name)
	}
	valid = true
	return key, publisher, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	checkOnly := (len(os.Args) == 2 || len(os.Args) == 3) && os.Args[1] == "--check"
	if !checkOnly && len(os.Args) != 5 {
		return fmt.Errorf("usage: sign-helper-release.go --check [PUBLIC_DIR] | BINARY VERSION OS ARCH")
	}
	profiles := []signingProfile{classic}
	if os.Getenv("GITHUB_REPOSITORY") == "r11234567/komari-agent" || os.Getenv(pq.env+"_KEY") != "" || os.Getenv(pq.env+"_KEY_ID") != "" || os.Getenv(pq.env+"_PUBLIC_JSON") != "" {
		profiles = append(profiles, pq)
	}
	var payload []byte
	if !checkOnly {
		var err error
		payload, err = releasePayload()
		if err != nil {
			return err
		}
	}
	for _, profile := range profiles {
		dir := ""
		if checkOnly && len(os.Args) == 3 {
			dir = os.Args[2]
		}
		if err := profile.process(payload, dir, checkOnly); err != nil {
			return err
		}
	}
	return nil
}

func (p signingProfile) process(payload []byte, dir string, checkOnly bool) error {
	key, publisher, err := p.loadKey()
	if err != nil {
		return err
	}
	defer clear(key)
	if checkOnly {
		fmt.Println("Publisher signing configuration matches the pinned public key:", publisher.KeyID)
		if dir == "" {
			return nil
		}
		data, err := json.Marshal(publisher)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, p.public), append(data, '\n'), 0o644)
	}
	signature, err := signatures.Sign(p.algorithm, key, payload)
	if err != nil {
		return err
	}
	out, err := json.Marshal(hostops.ReleaseManifest{Payload: payload, KeyID: publisher.KeyID, Signature: signature})
	if err != nil {
		return err
	}
	return os.WriteFile(os.Args[1]+p.manifest, append(out, '\n'), 0o644)
}

func releasePayload() ([]byte, error) {
	for _, value := range os.Args[2:] {
		if value == "" {
			return nil, fmt.Errorf("release version, OS and architecture must not be empty")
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
		return nil, fmt.Errorf("unexpected release asset name %q for %s/%s", name, osName, arch)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(b)
	return json.Marshal(hostops.ReleasePayload{Schema: "komari.release.v1", Component: component, Version: os.Args[2], OS: osName, Arch: arch, SHA256: hex.EncodeToString(hash[:])})
}
