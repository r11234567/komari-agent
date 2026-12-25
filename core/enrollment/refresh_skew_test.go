package enrollment

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestVerifyRefreshV2ResponseAcceptsModestClockSkew(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gen := uint64(1)
	id := credentials.Identity{
		AgentID:      "agent-1",
		AccessToken:  "old-at",
		RefreshToken: "old-rt",
		Generation:   &gen,
		PendingRefresh: &credentials.RefreshAttempt{
			RequestID: "req-1",
		},
		ControlPlaneKeys: []credentials.PinnedKey{{
			KeyID:     "panel-1",
			Algorithm: int32(securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519),
			Value:     base64.StdEncoding.EncodeToString(pub),
		}},
		PolicyAlgorithms: []int32{int32(securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519)},
	}
	// Panel clock 90s behind local clock => token expired 90s ago locally (within 2m skew).
	expired := time.Now().Add(-90 * time.Second)
	issued := &enrollmentv1.AgentCredentials{
		AgentId:               "agent-1",
		AccessToken:           "new-at",
		RefreshToken:          "new-rt",
		AccessTokenExpiresAt:  timestamppb.New(expired),
		RefreshTokenExpiresAt: timestamppb.New(expired),
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(issued)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	payload, err := json.Marshal(refreshV2Response{
		Protocol:          2,
		AgentID:           "agent-1",
		RequestID:         "req-1",
		Generation:        2,
		CredentialsSHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	env := &securityv1.SignedEnvelope{
		Payload: payload,
		Signatures: []*securityv1.Signature{{
			KeyId:     "panel-1",
			Algorithm: securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			Value:     ed25519.Sign(priv, payload),
		}},
	}
	nextGen, err := verifyRefreshV2Response(env, id, issued)
	if err != nil || nextGen != 2 {
		t.Fatalf("expected 90s clock skew to be accepted: gen=%d err=%v", nextGen, err)
	}
}
