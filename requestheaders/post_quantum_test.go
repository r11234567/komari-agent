package requestheaders

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/r11234567/komari-proto/signatures"
)

func TestPostQuantumDPoPProof(t *testing.T) {
	public, private, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	token := "test-token"
	proof, err := buildAgentProofJWT(signatures.MLDSA65, private, "POST", "https://agent.example/endpoint", "", token, "test-nonce", "test-digest", true)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || len(proof) > 16<<10 {
		t.Fatalf("unexpected JWT framing or size %d", len(proof))
	}
	decode := base64.RawURLEncoding.DecodeString
	headerBytes, err := decode(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header dpopHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatal(err)
	}
	if header.Alg != "ML-DSA-65" || header.JWK != (dpopJWK{Kty: "AKP", Alg: "ML-DSA-65", Pub: base64.RawURLEncoding.EncodeToString(public)}) {
		t.Fatal("unexpected JWS algorithm or JWK")
	}
	signature, err := decode(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(parts[0] + "." + parts[1])
	if !signatures.Verify(signatures.MLDSA65, public, payload, signature) {
		t.Fatal("DPoP message signature did not verify")
	}
	if signatures.Verify(signatures.Ed25519, public, payload, signature) {
		t.Fatal("post-quantum proof verified as Ed25519")
	}
}
