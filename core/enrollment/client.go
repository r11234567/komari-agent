// Package enrollment drives the Agent side of the device authorization grant.
//
// The flow is poll-based, and that is not a fallback. An Agent on a private
// mesh with its public ports closed cannot receive an inbound callback, so a
// redirect-based grant would be impossible on exactly the hosts this targets.
// The Agent asks for a code, prints a link, and polls until a human approves
// in a browser.
package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/signing"
	"github.com/komari-monitor/komari-agent/requestheaders"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	requestTimeout = 30 * time.Second
	// minimumPollInterval bounds how fast the Agent polls even if the server
	// asks for something unreasonable, so a misconfigured panel cannot turn
	// every enrolling Agent into a load source.
	minimumPollInterval = 2 * time.Second
	defaultPollInterval = 5 * time.Second
	maximumPollInterval = 30 * time.Second
)

// Client talks to the enrollment service. It is used before the Agent has any
// credentials, so nothing here requires authentication except the refresh
// call, which authenticates with the refresh token itself.
type Client struct {
	service       enrollmentv1connect.EnrollmentServiceClient
	endpoint      string
	postQuantum   bool
	agentCAFile   string
	agentPinFile  string
	agentPanelKey string
	preauthToken  string
}

// SetPreauthToken attaches a short-lived panel pre-authorization token to
// BeginEnrollment so the panel can auto-approve this machine immediately.
func (c *Client) SetPreauthToken(token string) {
	c.preauthToken = strings.TrimSpace(token)
}

// Progress reports what the operator should do. It is a callback rather than
// direct printing so the same flow serves an interactive login and a scripted
// install that renders the prompt differently.
type Progress func(Instruction)

// Instruction is what a human needs in order to approve this Agent.
type Instruction struct {
	VerificationURI         string
	VerificationURIComplete string
	UserCode                string
	ExpiresAt               time.Time
}

// PendingReauth contains the local signing key and the outstanding grant. It
// must be stored with the same protections as issued credentials.
type PendingReauth struct {
	Instruction Instruction
	DeviceCode  string
	Interval    time.Duration
	Identity    credentials.Identity
}

var ErrEnrollmentExpired = errors.New("enrollment request expired before credentials could be recovered")
var ErrEnrollmentDenied = errors.New("enrollment was denied in the control plane")

// New builds a client for one control plane endpoint.
func New(endpoint string, httpClient connect.HTTPClient) (*Client, error) {
	baseURL, err := normalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: requestTimeout}
	}
	return &Client{
		service:  enrollmentv1connect.NewEnrollmentServiceClient(httpClient, baseURL),
		endpoint: baseURL,
	}, nil
}

func NewPostQuantum(endpoint string, base *http.Client) (*Client, error) {
	return newPostQuantum(endpoint, base, credentials.Identity{KeyAlgorithm: signatures.MLDSA65})
}

func VerifyPanelFingerprint(ctx context.Context, endpoint string, base *http.Client, fingerprint string) (string, error) {
	endpoint, err := normalizeEndpoint(endpoint)
	if err != nil {
		return "", err
	}
	key, err := requestheaders.FetchPanelKey(ctx, base, endpoint, fingerprint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// DiscoverPanelKey retrieves the active ML-DSA-65 panel key over verified HTTPS
// without requiring a pre-shared SHA-256 fingerprint.
func DiscoverPanelKey(ctx context.Context, endpoint string, base *http.Client) (string, string, error) {
	endpoint, err := normalizeEndpoint(endpoint)
	if err != nil {
		return "", "", err
	}
	key, fingerprint, err := requestheaders.DiscoverPanelKey(ctx, base, endpoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key), fingerprint, nil
}

func newPostQuantum(endpoint string, base *http.Client, identity credentials.Identity) (*Client, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint != "" && !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	if base == nil {
		base = &http.Client{Timeout: requestTimeout}
	}
	client, err := requestheaders.PanelHTTPClient(base, endpoint, identity)
	if err != nil {
		return nil, err
	}
	c, err := New(endpoint, client)
	if err == nil {
		c.postQuantum = true
		c.agentPinFile = requestheaders.AgentPinFile(identity)
		if c.agentPinFile == "" {
			c.agentPanelKey = identity.AgentPanelKey
		}
		if c.agentPinFile == "" && c.agentPanelKey == "" {
			c.agentCAFile = requestheaders.AgentCAFile(identity)
		}
	}
	return c, err
}

func NewForIdentity(identity credentials.Identity, base *http.Client) (*Client, error) {
	if identity.Algorithm() == signatures.MLDSA65 {
		return newPostQuantum(identity.Endpoint, base, identity)
	}
	return New(identity.Endpoint, base)
}

// NewForPinnedHost enrolls over the transport already verified by komari-host.
func NewForPinnedHost(endpoint, panelKey string, transport *http.Client) (*Client, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(panelKey)
	if err != nil || signatures.PublicAlgorithm(key) != signatures.MLDSA65 || transport == nil {
		return nil, errors.New("verified ML-DSA-65 panel key and transport required")
	}
	c, err := New(endpoint, transport)
	if err != nil {
		return nil, err
	}
	c.postQuantum = true
	c.agentPanelKey = panelKey
	return c, nil
}

// Endpoint reports the normalized control plane URL this client enrolls with.
func (c *Client) Endpoint() string { return c.endpoint }

// Enroll runs the whole grant and returns a complete identity.
//
// The keypair is generated here and the private half never leaves this
// process, so the credentials the server issues are bound to a key only this
// machine holds.
func (c *Client) Enroll(ctx context.Context, scopes []string, progress Progress) (credentials.Identity, error) {
	return c.enroll(ctx, scopes, nil, progress)
}

// Reauth re-authenticates an already-registered agent whose refresh token has
// expired. It retains the Agent ID and keeps a keypair only if it meets the
// security profile of the selected endpoint.
func (c *Client) Reauth(ctx context.Context, identity credentials.Identity, progress Progress) (credentials.Identity, error) {
	if identity.AgentID == "" {
		return identity, errors.New("no agent ID is stored; run komari-agent login")
	}
	next, err := c.enroll(ctx, identity.Scopes, &identity, progress)
	if err != nil {
		return identity, err
	}
	if next.AgentID != identity.AgentID {
		return identity, errors.New("reapproval selected a different machine; bind to the original Agent ID")
	}
	// Reauth offered the existing public key, so returned credentials and the
	// locally retained keypair have the same identity.

	if c.postQuantum && (identity.Algorithm() != signatures.MLDSA65 || (c.agentPanelKey != "" && c.agentPanelKey != identity.AgentPanelKey)) {
		return next, nil
	}
	next.ControlPlaneKeys = identity.ControlPlaneKeys
	next.TrustRevision = identity.TrustRevision
	next.TrustSigningKeyID = identity.TrustSigningKeyID
	next.PolicyAlgorithms = identity.PolicyAlgorithms
	next.PolicyRequireAll = identity.PolicyRequireAll
	next.PolicyMinimumSignatures = identity.PolicyMinimumSignatures
	return next, nil
}

func (c *Client) enroll(ctx context.Context, scopes []string, existing *credentials.Identity, progress Progress) (credentials.Identity, error) {
	pending, err := c.beginEnrollment(ctx, scopes, existing)
	if err != nil {
		return credentials.Identity{}, err
	}
	if progress != nil {
		progress(pending.Instruction)
	}
	return c.finishEnrollment(ctx, pending)
}

// BeginPinnedReauth stages a same-origin reapproval for an installed Agent.
// The caller saves the grant before asking the panel to issue credentials.
func (c *Client) BeginPinnedReauth(ctx context.Context, existing credentials.Identity) (PendingReauth, error) {
	if c.agentPanelKey == "" || existing.AgentID == "" {
		return PendingReauth{}, errors.New("pinned transport and existing Agent ID are required")
	}
	return c.beginEnrollment(ctx, existing.Scopes, &existing)
}

func (c *Client) FinishPinnedReauth(ctx context.Context, pending PendingReauth) (credentials.Identity, error) {
	id := pending.Identity
	if c.agentPanelKey == "" || id.AgentPanelKey != c.agentPanelKey || id.Endpoint != c.endpoint || id.Algorithm() != signatures.MLDSA65 || id.AgentID == "" || pending.DeviceCode == "" {
		return credentials.Identity{}, errors.New("pending reapproval differs from the pinned transport or lacks an Agent ID")
	}
	return c.finishEnrollment(ctx, pending)
}

func (c *Client) beginEnrollment(ctx context.Context, scopes []string, existing *credentials.Identity) (PendingReauth, error) {
	algorithm := signatures.Ed25519
	if c.postQuantum {
		algorithm = signatures.MLDSA65
	}
	if existing != nil && existing.Algorithm() == signatures.MLDSA65 && !c.postQuantum {
		return PendingReauth{}, errors.New("post-quantum identity requires the post-quantum enrollment endpoint")
	}
	var pins credentials.Identity
	if c.postQuantum && (existing == nil || existing.Algorithm() != algorithm || (c.agentPanelKey != "" && c.agentPanelKey != existing.AgentPanelKey)) {
		keys, algorithms, all, minimum, err := c.FetchTrustBundle(ctx, "")
		if err != nil {
			return PendingReauth{}, fmt.Errorf("load the Agent endpoint trust bundle: %w", err)
		}
		pins.ControlPlaneKeys, pins.PolicyAlgorithms = keys, algorithms
		pins.PolicyRequireAll, pins.PolicyMinimumSignatures = all, minimum
		if c.agentPanelKey != "" {
			for _, key := range keys {
				if key.Value == c.agentPanelKey && key.Algorithm == int32(signatures.MLDSA65) {
					pins.TrustSigningKeyID = key.KeyID
					break
				}
			}
			if pins.TrustSigningKeyID == "" {
				return PendingReauth{}, errors.New("verified panel key is absent from the post-quantum trust bundle")
			}
		}
	}
	publicKey, privateKey, keyID, err := credentials.GenerateKeypairFor(algorithm)
	if err != nil {
		return PendingReauth{}, err
	}
	if existing != nil && existing.Algorithm() == algorithm {
		if _, err := existing.SigningKey(); err != nil {
			return PendingReauth{}, err
		}
		publicKey, privateKey, keyID = existing.PublicKey, existing.PrivateKey, existing.KeyID
	}
	rawPublic, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return PendingReauth{}, fmt.Errorf("encode agent public key: %w", err)
	}

	req := &enrollmentv1.BeginEnrollmentRequest{
		AgentPublicKey: &securityv1.PublicKey{
			Algorithm: algorithm,
			Value:     rawPublic,
			KeyId:     keyID,
		},
		Device:          localDevice(),
		RequestedScopes: scopes,
	}
	if existing != nil {
		req.ExistingAgentId = &existing.AgentID
	}
	connectReq := connect.NewRequest(req)
	if c.preauthToken != "" {
		connectReq.Header().Set("X-Komari-Preauth-Token", c.preauthToken)
	}
	begin, err := c.service.BeginEnrollment(ctx, connectReq)
	if err != nil {
		return PendingReauth{}, fmt.Errorf("begin enrollment: %w", err)
	}

	instruction := Instruction{
		VerificationURI:         begin.Msg.GetVerificationUri(),
		VerificationURIComplete: begin.Msg.GetVerificationUriComplete(),
		UserCode:                begin.Msg.GetUserCode(),
	}
	if expires := begin.Msg.GetExpiresAt(); expires.IsValid() {
		instruction.ExpiresAt = expires.AsTime()
	}
	deviceCode := begin.Msg.GetDeviceCode()
	if strings.TrimSpace(deviceCode) == "" {
		return PendingReauth{}, errors.New("control plane did not issue a device code")
	}
	pins.Endpoint, pins.AgentID = c.endpoint, req.GetExistingAgentId()
	pins.AgentCAFile, pins.AgentPinFile, pins.AgentPanelKey = c.agentCAFile, c.agentPinFile, c.agentPanelKey
	pins.PrivateKey, pins.PublicKey, pins.KeyID, pins.KeyAlgorithm = privateKey, publicKey, keyID, algorithm
	return PendingReauth{Instruction: instruction, DeviceCode: deviceCode, Interval: boundInterval(begin.Msg.GetPollInterval().AsDuration()), Identity: pins}, nil
}

func (c *Client) finishEnrollment(ctx context.Context, pending PendingReauth) (credentials.Identity, error) {
	interval, deviceCode, identity := boundInterval(pending.Interval), pending.DeviceCode, pending.Identity
	var keyProof []byte
	if c.postQuantum {
		private, err := identity.SigningKey()
		if err != nil {
			return credentials.Identity{}, err
		}
		keyProof, err = signatures.Sign(identity.Algorithm(), private, signatures.EnrollmentPollMessage(deviceCode))
		clear(private)
		if err != nil {
			return credentials.Identity{}, err
		}
	}

	firstPoll := true
	for {
		wait := interval
		if firstPoll && c.preauthToken != "" {
			wait = 300 * time.Millisecond
		}
		firstPoll = false
		// Waiting before the first poll is deliberate: the human has not had
		// time to open the link yet, so an immediate poll only ever returns
		// pending.
		select {
		case <-ctx.Done():
			return credentials.Identity{}, ctx.Err()
		case <-time.After(wait):
		}

		poll, err := c.service.PollEnrollment(ctx, connect.NewRequest(&enrollmentv1.PollEnrollmentRequest{
			DeviceCode: deviceCode,
			KeyProof:   keyProof,
		}))
		if err != nil {
			if c.postQuantum && (connect.CodeOf(err) == connect.CodeUnavailable || connect.CodeOf(err) == connect.CodeDeadlineExceeded) && ctx.Err() == nil {
				continue
			}
			return credentials.Identity{}, fmt.Errorf("poll enrollment: %w", err)
		}
		if next := poll.Msg.GetPollInterval().AsDuration(); next > 0 {
			interval = boundInterval(next)
		}

		switch poll.Msg.GetState() {
		case enrollmentv1.EnrollmentState_ENROLLMENT_STATE_PENDING:
			continue
		case enrollmentv1.EnrollmentState_ENROLLMENT_STATE_SLOW_DOWN:
			// The server is asking for room rather than refusing, so back off
			// instead of failing the enrollment.
			interval = boundInterval(interval * 2)
			continue
		case enrollmentv1.EnrollmentState_ENROLLMENT_STATE_APPROVED:
			issued := poll.Msg.GetCredentials()
			if issued == nil {
				return credentials.Identity{}, errors.New("control plane approved enrollment without issuing credentials")
			}
			if identity.AgentID != "" && issued.GetAgentId() != identity.AgentID {
				return credentials.Identity{}, errors.New("reapproval selected a different machine; bind to the original Agent ID")
			}
			if c.postQuantum && (issued.GetAgentId() == "" || issued.GetAccessToken() == "" || issued.GetRefreshToken() == "") {
				return credentials.Identity{}, errors.New("control plane returned incomplete post-quantum credentials")
			}
			identity.AgentID = issued.GetAgentId()
			identity.AccessToken, identity.RefreshToken = issued.GetAccessToken(), issued.GetRefreshToken()
			identity.AccessTokenExpiresAt, identity.RefreshTokenExpiresAt = timeOrZero(issued.GetAccessTokenExpiresAt()), timeOrZero(issued.GetRefreshTokenExpiresAt())
			identity.Scopes, identity.EnrolledAt = issued.GetScopes(), time.Now().UTC()
			return identity, nil
		case enrollmentv1.EnrollmentState_ENROLLMENT_STATE_DENIED:
			return credentials.Identity{}, ErrEnrollmentDenied
		case enrollmentv1.EnrollmentState_ENROLLMENT_STATE_EXPIRED:
			return credentials.Identity{}, ErrEnrollmentExpired
		default:
			if detail := poll.Msg.GetError(); detail != nil {
				return credentials.Identity{}, fmt.Errorf("enrollment failed: %s", detail.GetMessage())
			}
			return credentials.Identity{}, errors.New("control plane returned an unrecognized enrollment state")
		}
	}
}

// Refresh rotates the credential pair.
//
// The refresh token alone is not sufficient: the request carries a signature
// made with the enrolled key, so a leaked refresh token cannot mint new
// credentials on its own.
func (c *Client) Refresh(ctx context.Context, identity credentials.Identity) (credentials.Identity, error) {
	if (identity.Algorithm() == signatures.MLDSA65) != c.postQuantum {
		return identity, errors.New("credential signing algorithm does not match the enrollment transport")
	}
	if strings.TrimSpace(identity.RefreshToken) == "" {
		return identity, errors.New("no refresh token is stored; run komari-agent login")
	}

	if identity.PendingRefresh == nil {
		return identity, errors.New("persist a pending refresh request before sending")
	}
	// Establish trust before rotating: a trust-fetch failure must not strand a
	// newly issued pair. The caller supplies the existing local pins.
	if len(identity.ControlPlaneKeys) == 0 {
		return identity, errors.New("no panel signing key is pinned; install the verified key with 'komari-agent trust refresh --public-key'")
	}
	proof, err := signRefreshV2(identity)
	if err != nil {
		return identity, err
	}
	response, err := c.service.RefreshCredentials(ctx, connect.NewRequest(&enrollmentv1.RefreshCredentialsRequest{RefreshToken: identity.RefreshToken, Proof: proof}))
	if err != nil {
		return identity, fmt.Errorf("refresh credentials: %w", refreshError(err))
	}
	issued := response.Msg.GetCredentials()
	generation, err := verifyRefreshV2Response(response.Msg.GetProof(), identity, issued)
	if err != nil {
		return identity, fmt.Errorf("refresh response signature rejected: %w", err)
	}

	next := identity
	next.Generation = &generation
	if id := issued.GetAgentId(); id != "" {
		next.AgentID = id
	}
	next.AccessToken = issued.GetAccessToken()
	next.AccessTokenExpiresAt = timeOrZero(issued.GetAccessTokenExpiresAt())
	if token := issued.GetRefreshToken(); token != "" {
		next.RefreshToken = token
		next.RefreshTokenExpiresAt = timeOrZero(issued.GetRefreshTokenExpiresAt())
	}
	next.Scopes = append([]string(nil), issued.GetScopes()...)
	return next, nil
}

// FetchTrustBundle retrieves the control-plane signing keys and policy.
func (c *Client) FetchTrustBundle(ctx context.Context, agentID string) ([]credentials.PinnedKey, []int32, bool, uint32, error) {
	response, err := c.service.GetTrustBundle(ctx, connect.NewRequest(&enrollmentv1.GetTrustBundleRequest{
		AgentId: agentID,
	}))
	if err != nil {
		return nil, nil, false, 0, fmt.Errorf("fetch trust bundle: %w", err)
	}
	keys := make([]credentials.PinnedKey, 0, len(response.Msg.GetSigningKeys()))
	for _, key := range response.Msg.GetSigningKeys() {
		pinned := credentials.PinnedKey{
			Algorithm: int32(key.GetAlgorithm()),
			Value:     base64.StdEncoding.EncodeToString(key.GetValue()),
			KeyID:     key.GetKeyId(),
			NotBefore: timeOrZero(key.GetNotBefore()),
		}
		if expiry := key.GetNotAfter(); expiry.IsValid() {
			at := expiry.AsTime()
			pinned.NotAfter = &at
		}
		keys = append(keys, pinned)
	}
	policy := response.Msg.GetPolicy()
	algorithms := make([]int32, 0, len(policy.GetAcceptedAlgorithms()))
	for _, algorithm := range policy.GetAcceptedAlgorithms() {
		algorithms = append(algorithms, int32(algorithm))
	}
	if c.postQuantum {
		if len(algorithms) != 1 || algorithms[0] != int32(signatures.MLDSA65) || policy.GetMinimumSignatures() != 1 || len(keys) == 0 {
			return nil, nil, false, 0, errors.New("panel did not provide an ML-DSA-65 trust policy")
		}
		for _, key := range response.Msg.GetSigningKeys() {
			if _, err := trustKey(key, signatures.MLDSA65); err != nil {
				return nil, nil, false, 0, err
			}
		}
	}
	return keys, algorithms, policy.GetRequireAll(), policy.GetMinimumSignatures(), nil
}

// verifyResponseEnvelope checks the pinned key policy and binds the verified
// response payload to the credentials issued by the legacy renewal endpoint.
func verifyResponseEnvelope(envelope *securityv1.SignedEnvelope, identity credentials.Identity, issued *enrollmentv1.AgentCredentials) error {
	if _, err := signing.New(identity, nil).VerifyEnvelopeSignatures(envelope); err != nil {
		return fmt.Errorf("refresh response verification: %w", err)
	}
	payload := envelope.GetPayload()

	// Verify that the signed payload binds to the newly issued credentials
	if issued != nil {
		matched := false
		var instruction securityv1.SignedInstruction
		if err := proto.Unmarshal(payload, &instruction); err == nil && (instruction.AgentId != "" || len(instruction.Body) > 0) {
			agentMatch := instruction.AgentId == identity.AgentID || instruction.AgentId == issued.GetAgentId()
			if agentMatch {
				bodyStr := string(instruction.Body)
				tokenDigest := sha256.Sum256([]byte(issued.GetAccessToken()))
				tokenHashHex := hex.EncodeToString(tokenDigest[:])
				if strings.Contains(bodyStr, issued.GetAccessToken()) ||
					strings.Contains(bodyStr, tokenHashHex) ||
					bytes.Equal(instruction.Body, []byte(issued.GetAccessToken())) {
					matched = true
				}
			}
		}
		if !matched {
			payloadStr := string(payload)
			agentMatch := strings.Contains(payloadStr, identity.AgentID) || (issued.GetAgentId() != "" && strings.Contains(payloadStr, issued.GetAgentId()))
			tokenMatch := strings.Contains(payloadStr, issued.GetAccessToken())
			if !tokenMatch && issued.GetAccessToken() != "" {
				tokenDigest := sha256.Sum256([]byte(issued.GetAccessToken()))
				tokenMatch = strings.Contains(payloadStr, hex.EncodeToString(tokenDigest[:]))
			}
			if agentMatch && tokenMatch {
				matched = true
			}
		}
		if !matched {
			return errors.New("refresh response proof payload does not match the issued credentials")
		}
	}

	return nil
}

// The operator typed the panel's domain by hand, so first contact is where
// trust is established. Showing the fingerprint is what lets a later
// substitution be noticed rather than silently accepted.
func Fingerprint(key credentials.PinnedKey) string {
	raw, err := base64.StdEncoding.DecodeString(key.Value)
	if err != nil {
		return "unreadable"
	}
	digest := sha256.Sum256(raw)
	return base64.RawStdEncoding.EncodeToString(digest[:])
}

// signRefreshProof signs the refresh token with the enrolled key.
func signRefreshProof(identity credentials.Identity) (*securityv1.SignedEnvelope, error) {
	key, err := identity.SigningKey()
	if err != nil {
		return nil, err
	}
	// The payload binds the agent, the token being exchanged and a timestamp,
	// so a captured proof is not reusable for a different agent or
	// indefinitely.
	payload := []byte(strings.Join([]string{
		"komari-refresh-v1",
		identity.AgentID,
		identity.RefreshToken,
		time.Now().UTC().Format(time.RFC3339),
	}, "\n"))
	signature := ed25519.Sign(key, payload)
	return &securityv1.SignedEnvelope{
		Payload: payload,
		Signatures: []*securityv1.Signature{{
			Algorithm: securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			Value:     signature,
			KeyId:     identity.KeyID,
		}},
	}, nil
}

func localDevice() *enrollmentv1.DeviceIdentity {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}
	return &enrollmentv1.DeviceIdentity{
		Hostname:        hostname,
		OperatingSystem: runtime.GOOS,
		Architecture:    runtime.GOARCH,
		Fingerprint:     hostFingerprint(hostname),
	}
}

// hostFingerprint is a stable identifier used to recognize a re-enrollment of
// the same machine. It is derived from machine-id where available so that a
// hostname change does not look like a different host.
func hostFingerprint(hostname string) string {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if data, err := os.ReadFile(path); err == nil {
			if value := strings.TrimSpace(string(data)); value != "" {
				digest := sha256.Sum256([]byte(value))
				return base64.RawURLEncoding.EncodeToString(digest[:16])
			}
		}
	}
	digest := sha256.Sum256([]byte(hostname + "|" + runtime.GOOS + "|" + runtime.GOARCH))
	return base64.RawURLEncoding.EncodeToString(digest[:16])
}

func normalizeEndpoint(endpoint string) (string, error) {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		return "", errors.New("a control plane endpoint is required")
	}
	if !strings.Contains(trimmed, "://") {
		// An operator typing a bare domain means the panel, and defaulting to
		// HTTPS is the safe reading of an ambiguous input.
		trimmed = "https://" + trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid control plane endpoint %q: %w", endpoint, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("control plane endpoint must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("control plane endpoint %q has no host", endpoint)
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

func boundInterval(value time.Duration) time.Duration {
	if value <= 0 {
		return defaultPollInterval
	}
	if value < minimumPollInterval {
		return minimumPollInterval
	}
	if value > maximumPollInterval {
		return maximumPollInterval
	}
	return value
}

func timeOrZero(value *timestamppb.Timestamp) time.Time {
	if value == nil || !value.IsValid() {
		return time.Time{}
	}
	return value.AsTime().UTC()
}
