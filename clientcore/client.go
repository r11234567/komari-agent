// Package clientcore owns the Agent's Connect transport. Legacy v1/v2 remains
// outside this package and is selected only when the Connect endpoint is absent
// or the transport cannot be reached.
package clientcore

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/capability"
	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/enrollment"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/installation"
	"github.com/komari-monitor/komari-agent/core/privileged"
	"github.com/komari-monitor/komari-agent/core/runtimeconfig"
	"github.com/komari-monitor/komari-agent/core/signing"
	"github.com/komari-monitor/komari-agent/dnsresolver"
	"github.com/komari-monitor/komari-agent/monitoring"
	"github.com/komari-monitor/komari-agent/requestheaders"
	"github.com/komari-monitor/komari-agent/server"
	"github.com/komari-monitor/komari-agent/terminal"
	"github.com/komari-monitor/komari-agent/update"
	"github.com/r11234567/komari-proto/agenttransport"
	agentv1 "github.com/r11234567/komari-proto/gen/go/komari/agent/v1"
	agentv1connect "github.com/r11234567/komari-proto/gen/go/komari/agent/v1/agentv1connect"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
	configv1connect "github.com/r11234567/komari-proto/gen/go/komari/config/v1/configv1connect"
	execv1 "github.com/r11234567/komari-proto/gen/go/komari/exec/v1"
	execv1connect "github.com/r11234567/komari-proto/gen/go/komari/exec/v1/execv1connect"
	filev1connect "github.com/r11234567/komari-proto/gen/go/komari/file/v1/filev1connect"
	hostv1connect "github.com/r11234567/komari-proto/gen/go/komari/host/v1/hostv1connect"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	metricsv1connect "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	networkv1 "github.com/r11234567/komari-proto/gen/go/komari/network/v1"
	networkv1connect "github.com/r11234567/komari-proto/gen/go/komari/network/v1/networkv1connect"
	"github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1/pluginjobv1connect"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	reportv1connect "github.com/r11234567/komari-proto/gen/go/komari/report/v1/reportv1connect"
	websshv1 "github.com/r11234567/komari-proto/gen/go/komari/webssh/v1"
	websshv1connect "github.com/r11234567/komari-proto/gen/go/komari/webssh/v1/websshv1connect"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	requestDeadline           = 15 * time.Second
	configDeadline            = 30 * time.Second
	configPollInterval        = 5 * time.Minute
	agentDuplexProtocolHeader = "X-Komari-Agent-Duplex-Protocol"
)

var (
	ErrLegacyFallback   = errors.New("Connect transport is unavailable; use legacy compatibility transport")
	ErrUnconfigured     = errors.New("neither endpoint nor token is configured; specify --endpoint and --token or enroll via 'komari-agent login'")
	ErrPermissionDenied = errors.New("panel revoked credentials or permission was denied (HTTP 403 / PERMISSION_DENIED)")
)

type Client struct {
	host              hostv1connect.HostServiceClient
	hostManifest      *hostops.Manifest
	hostPolicy        *hostops.Policy
	hostTrust         *hostops.Trust
	startupID         string
	receiptMu         sync.Mutex
	privilegedMu      sync.Mutex
	runtimeSyncMu     sync.Mutex
	runtimeReconciled bool

	config         configv1connect.ConfigServiceClient
	privileged     configv1connect.PrivilegedDeliveryServiceClient
	events         agentv1connect.AgentEventServiceClient
	pluginJobs     pluginjobv1connect.PluginJobServiceClient
	report         reportv1connect.AgentReportServiceClient
	metrics        metricsv1connect.MetricsServiceClient
	network        networkv1connect.NetworkProbeServiceClient
	execution      execv1connect.ExecutionServiceClient
	webssh         websshv1connect.WebSSHServiceClient
	files          filev1connect.FileServiceClient
	websshGRPC     websshv1connect.WebSSHServiceClient
	filesGRPC      filev1connect.FileServiceClient
	useDuplexGRPC  atomic.Bool
	endpoint       string
	tokenMu        sync.RWMutex
	token          string
	refreshMu      sync.Mutex
	refreshRetryAt time.Time
	refreshLastErr error
	agentMu        sync.RWMutex
	agentID        string
	sequence       atomic.Uint64
	gpuAccepted    sync.Once
	store          *runtimeconfig.Store
	// privilegedStore is daemon-owned. Only a verified current v2 approval can
	// activate a same-identity candidate; host actions remain unavailable.
	privilegedStore           *privileged.Store
	trafficMonitoring         atomic.Pointer[reportv1.TrafficMonitoringStatus]
	reportedTrafficMonitoring atomic.Pointer[reportv1.TrafficMonitoringStatus]
	reportedUpgradeReadiness  atomic.Pointer[reportv1.PanelUpgradeReadiness]
	lastReadinessCheckAt      atomic.Int64
	lastConnectedMarkerAt     atomic.Int64
	// credentialStore holds the enrolled identity, including the panel signing
	// keys this Agent pinned. It is what makes a delivered instruction
	// attributable rather than merely well-formed.
	credentialStore *credentials.Store
	// replayGuard remembers which instruction nonces were already carried out,
	// persisted so a restart cannot reopen the window.
	replayGuard       *signing.ReplayGuard
	cfg               *flags_pkg.Config
	dpopNonces        *requestheaders.NonceStore
	transferTransport http.RoundTripper

	probeCancelMu sync.Mutex
	probeCancel   context.CancelFunc
}

func (c *Client) setProbeCancel(cancel context.CancelFunc) {
	c.probeCancelMu.Lock()
	defer c.probeCancelMu.Unlock()
	c.probeCancel = cancel
}

func (c *Client) cancelProbes() {
	c.probeCancelMu.Lock()
	defer c.probeCancelMu.Unlock()
	if c.probeCancel != nil {
		c.probeCancel()
	}
}

// identity returns the enrolled identity, if this Agent has one.
func (c *Client) identity() (credentials.Identity, bool) {
	if c.credentialStore == nil {
		return credentials.Identity{}, false
	}
	id, ok := c.credentialStore.Identity()
	if ok && c.hostTrust != nil {
		if id.AgentID != c.hostTrust.AgentID || id.Endpoint != c.hostTrust.Endpoint {
			return credentials.Identity{}, false
		}
		id.ControlPlaneKeys = c.hostTrust.PanelKeys
		id.PolicyAlgorithms = c.hostTrust.Identity().PolicyAlgorithms
		id.PolicyRequireAll = false
		id.PolicyMinimumSignatures = 1
	}
	return id, ok
}

func (c *Client) tokenValue() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.token
}

func (c *Client) updateToken(token string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.token = token
}

func (c *Client) refreshCredentials(ctx context.Context, oldToken string) (resultErr error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	if c.tokenValue() != oldToken && c.tokenValue() != "" {
		return nil
	}

	if c.refreshLastErr != nil && time.Now().Before(c.refreshRetryAt) {
		return c.refreshLastErr
	}
	defer func() {
		if resultErr == nil {
			c.refreshLastErr = nil
			c.refreshRetryAt = time.Time{}
			return
		}
		delay := 5 * time.Second
		if permanentCredentialRejection(resultErr) {
			delay = 15 * time.Minute
		}
		c.refreshLastErr = resultErr
		c.refreshRetryAt = time.Now().Add(delay)
	}()
	identity, ok := c.identity()
	if !ok || strings.TrimSpace(identity.RefreshToken) == "" {
		return errors.New("no refresh token available for credential refresh")
	}
	if len(identity.ControlPlaneKeys) == 0 {
		return errors.New("no panel signing key is pinned; install the verified key with 'komari-agent trust refresh --public-key'")
	}

	refreshClient := dnsresolver.GetHTTPClientWithPreference(requestDeadline, flags_pkg.GlobalConfig.PreferIPVersion)
	refreshIdentity := identity
	if identity.Algorithm() != signatures.MLDSA65 && c.endpoint != "" {
		refreshIdentity.Endpoint = c.endpoint
	}
	enrollClient, err := enrollment.NewForIdentity(refreshIdentity, refreshClient)
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	pending, err := c.credentialStore.BeginRefresh()
	if err != nil {
		return fmt.Errorf("persist pending refresh: %w", err)
	}
	pending.ControlPlaneKeys = identity.ControlPlaneKeys
	pending.PolicyAlgorithms = identity.PolicyAlgorithms
	pending.PolicyRequireAll = identity.PolicyRequireAll
	pending.PolicyMinimumSignatures = identity.PolicyMinimumSignatures
	refreshed, err := enrollClient.Refresh(ctx, pending)
	if err != nil {
		return fmt.Errorf("refresh credentials: %w", err)
	}

	if err := c.credentialStore.CommitRefresh(pending, refreshed); err != nil {
		return fmt.Errorf("save refreshed identity: %w", err)
	}

	c.updateToken(refreshed.AccessToken)
	log.Printf("Successfully refreshed and persisted access token (expires at %s)", refreshed.AccessTokenExpiresAt)
	return nil
}

func wrapWithDPoP(httpClient *http.Client, client *Client) *http.Client {
	wrapped := requestheaders.WithNonceBootstrap(requestheaders.WrapWithDPoPAndNonces(httpClient, func() (credentials.Identity, bool) {
		return client.identity()
	}, func() string {
		return client.tokenValue()
	}, func(ctx context.Context, oldToken string) error {
		return client.refreshCredentials(ctx, oldToken)
	}, client.dpopNonces))
	if transport, ok := wrapped.Transport.(*requestheaders.DPoPTransport); ok {
		transport.IsFatalRefreshErr = permanentCredentialRejection
	}
	return wrapped
}

func (c *Client) agentIDValue() string {
	c.agentMu.RLock()
	defer c.agentMu.RUnlock()
	return c.agentID
}

func (c *Client) rememberAgentID(agentID string) {
	if strings.TrimSpace(agentID) == "" {
		return
	}
	c.agentMu.Lock()
	if c.agentID == "" {
		c.agentID = agentID
	}
	c.agentMu.Unlock()
}

var processStartupID = uuid.NewString()

func New(config *flags_pkg.Config, store *runtimeconfig.Store) (*Client, error) {
	// A credential store holds the enrolled identity (from device-code login).
	// Open it first so an Agent started without CLI flags can load its persisted
	// endpoint, token, and agent ID automatically.
	credentialStore, credentialErr := credentials.Open(config.CredentialsFile)
	if credentialErr != nil {
		log.Printf("Enrolled identity unavailable; privileged delivery is disabled: %v", credentialErr)
		credentialStore = nil
	}

	var endpoint, token, agentID string
	var identity credentials.Identity
	if credentialStore != nil {
		if stored, ok := credentialStore.Identity(); ok && stored.AgentID != "" && stored.AccessToken != "" {
			identity = stored
			endpoint = strings.TrimSpace(identity.Endpoint)
			token = strings.TrimSpace(identity.AccessToken)
			agentID = strings.TrimSpace(identity.AgentID)
		}
	}

	if endpoint == "" {
		endpoint = strings.TrimSpace(config.Endpoint)
	}
	if token == "" {
		token = strings.TrimSpace(config.Token)
	}

	if endpoint == "" || token == "" {
		path := config.CredentialsFile
		if path == "" {
			path = credentials.DefaultPath()
		}
		if credentialErr != nil {
			return nil, fmt.Errorf("%w; credentials file %s: %v", ErrUnconfigured, path, credentialErr)
		}
		return nil, fmt.Errorf("%w; no usable credentials at %s (login must use the same --credentials-file and service account)", ErrUnconfigured, path)
	}
	if (os.Getenv(agenttransport.RootFileEnv) != "" || os.Getenv(agenttransport.PinFileEnv) != "") && identity.Algorithm() != signatures.MLDSA65 {
		return nil, errors.New("the configured post-quantum transport requires an ML-DSA-65 enrollment")
	}

	config.Endpoint = endpoint
	config.Token = token

	baseURL, err := connectBaseURL(endpoint)
	if err != nil {
		return nil, err
	}
	// A privileged state file that cannot be opened must not stop the Agent
	// from reporting: the settings in force are already the restrictive
	// default, and refusing to start would turn a storage problem into an
	// outage. The privileged watch is skipped instead.
	privilegedStore, privilegedErr := privileged.Open(config.PrivilegedStateFile)
	if privilegedErr != nil {
		log.Printf("Privileged configuration state unavailable; privileged delivery is disabled: %v", privilegedErr)
		privilegedStore = nil
	}
	if credentialStore == nil {
		privilegedStore = nil
	}
	if privilegedStore != nil {
		privileged.SetActive(privilegedStore)
	}
	c := &Client{
		startupID:       processStartupID,
		endpoint:        endpoint,
		token:           token,
		agentID:         agentID,
		store:           store,
		privilegedStore: privilegedStore,
		credentialStore: credentialStore,
		replayGuard:     signing.NewReplayGuard(config.ReplayStateFile),
		cfg:             config,
		dpopNonces:      requestheaders.NewNonceStore(),
	}
	if config.ServiceManifestFile != "" {
		m, e := hostops.ReadManifest(config.ServiceManifestFile)
		if e == nil {
			c.hostPolicy, e = hostops.ReadPolicy(m)
			if e == nil {
				c.hostManifest = m
			}
		}
		if e != nil {
			log.Printf("Privileged v2 installation policy unavailable: %v", e)
		}
		if c.hostManifest != nil {
			trust, trustErr := hostops.ReadTrust(c.hostManifest)
			if trustErr == nil {
				if trust.AgentID != agentID || trust.Endpoint != endpoint || trust.Identity().Algorithm() != identity.Algorithm() {
					return nil, errors.New("enrollment identity differs from protected host trust")
				}
				if trust.AgentCAFile != "" {
					if trust.AgentCAFile != requestheaders.AgentCAFile(identity) {
						return nil, errors.New("configured Agent CA differs from protected host trust")
					}
					if err := hostops.TrustedPath(trust.AgentCAFile); err != nil {
						return nil, err
					}
				}
				if trust.AgentPinFile != requestheaders.AgentPinFile(identity) {
					return nil, errors.New("configured Agent transport pin differs from protected host trust")
				}
				if trust.AgentPanelKey != identity.AgentPanelKey {
					if trust.TrustRevision == 0 || trust.AgentPanelKey == "" || trust.TrustSigningKeyID == "" {
						return nil, errors.New("configured Agent transport pin differs from protected host trust")
					}
					// Only the root-owned trust store can authorize this change.
					// Commit it as the service account and retain the Agent's credentials.
					renewed := trust.Identity()
					if err := credentialStore.ApplyVerifiedTrustBundle(identity, renewed); err != nil {
						return nil, fmt.Errorf("adopt the verified Host transport pin: %w", err)
					}
					identity, _ = credentialStore.Identity()
				}
				c.hostTrust = trust
				if err := c.validatePersistedPrivileged(); err != nil {
					return nil, err
				}
			} else if !os.IsNotExist(trustErr) {
				return nil, fmt.Errorf("protected host trust invalid: %w", trustErr)
			}
		}
	}
	httpClient := dnsresolver.GetHTTPClientWithPreference(requestDeadline, config.PreferIPVersion)
	networkHTTPClient := dnsresolver.GetHTTPClientWithPreference(35*time.Second, config.PreferIPVersion)
	streamHTTPClient := dnsresolver.GetStreamingHTTPClientWithPreference(config.PreferIPVersion)
	if identity.Algorithm() == signatures.MLDSA65 {
		httpClient, err = requestheaders.PanelHTTPClient(httpClient, baseURL, identity)
		if err != nil {
			return nil, err
		}
		networkHTTPClient, err = requestheaders.SharePanelHTTPClient(httpClient, networkHTTPClient, baseURL, identity)
		if err != nil {
			return nil, err
		}
		streamHTTPClient, err = requestheaders.SharePanelHTTPClient(httpClient, streamHTTPClient, baseURL, identity)
		if err != nil {
			return nil, err
		}
		c.transferTransport = streamHTTPClient.Transport
	}

	c.host = hostv1connect.NewHostServiceClient(wrapWithDPoP(httpClient, c), baseURL)
	c.config = configv1connect.NewConfigServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.privileged = configv1connect.NewPrivilegedDeliveryServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.events = agentv1connect.NewAgentEventServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	newPluginJobClient(c, wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.report = reportv1connect.NewAgentReportServiceClient(wrapWithDPoP(httpClient, c), baseURL)
	c.metrics = metricsv1connect.NewMetricsServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.network = networkv1connect.NewNetworkProbeServiceClient(wrapWithDPoP(networkHTTPClient, c), baseURL)
	c.execution = execv1connect.NewExecutionServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.webssh = websshv1connect.NewWebSSHServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.files = filev1connect.NewFileServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL)
	c.websshGRPC = websshv1connect.NewWebSSHServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL, connect.WithGRPC())
	c.filesGRPC = filev1connect.NewFileServiceClient(wrapWithDPoP(streamHTTPClient, c), baseURL, connect.WithGRPC())

	return c, nil
}

func (c *Client) Run(ctx context.Context) error {
	ctx, restart := context.WithCancel(ctx)
	defer restart()
	if identity, ok := c.identity(); ok {
		trafficCtx, stopTraffic := context.WithCancel(ctx)
		trafficDone := make(chan struct{})
		go func() { defer close(trafficDone); c.runTrafficSamples(trafficCtx, identity) }()
		defer func() { stopTraffic(); <-trafficDone }()
		if inbox := evidenceInbox(); inbox != "" {
			evidenceDone := make(chan struct{})
			go func() {
				defer close(evidenceDone)
				c.runTrafficEvidence(trafficCtx, identity, inbox)
			}()
			defer func() { stopTraffic(); <-evidenceDone }()
		} else {
			monitoringDone := make(chan struct{})
			go func() {
				defer close(monitoringDone)
				c.runManagedTrafficMonitoring(trafficCtx, identity)
			}()
			defer func() { stopTraffic(); <-monitoringDone }()
		}
	}
	// Renewal starts before configuration synchronization so an expired AT or
	// startup backoff cannot postpone recovery. All paths share refreshMu.
	renewalCtx, stopRenewal := context.WithCancel(ctx)
	renewalDone := make(chan struct{})
	go func() { defer close(renewalDone); c.runCredentialRenewal(renewalCtx) }()
	defer func() { stopRenewal(); <-renewalDone }()
	trustDone := make(chan struct{})
	go func() { defer close(trustDone); c.runVerifiedTrustRenewal(renewalCtx, restart) }()
	defer func() { stopRenewal(); <-trustDone }()
	initPending := false
	if err := c.initializeHost(ctx); err != nil {
		initPending = true
		log.Printf("Host protocol/baseline initialization pending: %v", err)
	}
	// Startup is where a rejection is most expensive: returning an error here
	// sends the caller back through New + the whole handshake, so a panel that
	// is rate limiting or briefly refusing the token would be re-handshaked at
	// connection cadence indefinitely. Wait it out here instead, and only give
	// up on failures that genuinely need a fresh client.
	var startRetry retryPolicy
	for {
		err := c.SyncConfig(ctx)
		if err == nil {
			break
		}
		if permanentCredentialRejection(err) {
			log.Printf("[FATAL] The enrollment service rejected refresh credentials. Stopping. Please re-enroll via 'komari-agent login'")
			return classify(err)
		}
		if !isTransientRejection(err) {
			return classify(err)
		}
		logTransientRejection("configuration sync", err)
		if !startRetry.Wait(ctx, err) {
			return nil
		}
	}
	for {
		err := c.SubmitReport(ctx)
		if err == nil {
			break
		}
		if permanentCredentialRejection(err) {
			log.Printf("[FATAL] The enrollment service rejected refresh credentials. Stopping. Please re-enroll via 'komari-agent login'")
			return classify(err)
		}
		if !isTransientRejection(err) {
			return classify(err)
		}
		logTransientRejection("initial basic info report", err)
		if !startRetry.Wait(ctx, err) {
			return nil
		}
	}
	if err := c.publishAgentEvent(ctx, agentv1.AgentEventType_AGENT_EVENT_TYPE_STARTED, "Connect transport started"); err != nil && !isUnsupported(err) {
		log.Printf("Failed to publish Agent lifecycle event: %v", err)
	}
	probeCtx, stopProbes := context.WithCancel(ctx)
	c.setProbeCancel(stopProbes)

	var probes sync.WaitGroup
	start := func(worker func(context.Context)) {
		probes.Add(1)
		go func() {
			defer probes.Done()
			worker(probeCtx)
		}()
	}
	capabilities := capability.Detect(runtimeconfig.RemoteControlEnabled())
	if initPending {
		start(c.runHostInitialization)
	}
	start(c.runAgentEvents)
	start(c.runPluginJobs)
	start(c.runQGAAudit)
	start(c.runConfigUpdates)
	start(c.runReceiptOutbox)
	if c.privilegedStore != nil {
		start(c.runPrivilegedUpdates)
	}
	start(c.runPingProbes)
	start(c.runExecutions)
	start(c.runRemoteSessions)
	start(c.runFileOperations)
	if capabilities.ReturnRouteProbe != nil && capabilities.ReturnRouteProbe.Available {
		start(c.runReturnRouteProbes)
	}
	defer func() {
		c.setProbeCancel(nil)
		stopProbes()
		probes.Wait()
		if ctx.Err() == nil {
			return
		}
		shutdownEventDeadline := 2 * time.Second
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownEventDeadline)
		defer shutdownCancel()
		if err := c.publishAgentEvent(shutdownCtx, agentv1.AgentEventType_AGENT_EVENT_TYPE_STOPPING, "Connect transport stopped"); err != nil && !isUnsupported(err) {
			log.Printf("Failed to publish Agent shutdown event: %v", err)
		}
	}()
	// Periodic metric batches are unary by default. Connect bidi streams require
	// end-to-end HTTP/2 support and can stall behind otherwise valid HTTP/3 or
	// HTTP/1.1 reverse proxies, while unary Connect works across all transports.
	return c.runUnaryMetricLoop(ctx)
}

const streamIdleTimeout = 75 * time.Second

var errStreamIdleTimeout = errors.New("control stream idle timeout")

// streamWatchdog cancels the returned stream context if touch is not called
// within idle, catching half-open TCP connections that stop delivering frames.
func streamWatchdog(parent context.Context, idle time.Duration) (context.Context, func(), func()) {
	streamCtx, cancel := context.WithCancel(parent)
	timer := time.AfterFunc(idle, cancel)
	touch := func() { timer.Reset(idle) }
	stop := func() {
		timer.Stop()
		cancel()
	}
	return streamCtx, touch, stop
}

func (c *Client) runAgentEvents(ctx context.Context) {
	after := ""
	var retry retryPolicy
	for ctx.Err() == nil {
		streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
		req := connect.NewRequest(&agentv1.SubscribeEventsRequest{AgentId: c.agentIDValue(), AfterEventId: after})
		c.authorize(req.Header())
		stream, err := c.events.SubscribeEvents(streamCtx, req)
		if err != nil {
			timedOut := streamCtx.Err() != nil && ctx.Err() == nil
			stopWatchdog()
			if timedOut {
				err = errStreamIdleTimeout
			}
			if isUnsupported(err) || !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		received := false
		for stream.Receive() {
			touch()
			received = true
			if stream.Msg().GetHeartbeat() {
				continue
			}
			event := stream.Msg().Event
			if event == nil {
				continue
			}
			ackCtx, cancel := context.WithTimeout(ctx, requestDeadline)
			ack := connect.NewRequest(&agentv1.AcknowledgeEventRequest{AgentId: c.agentIDValue(), EventId: event.EventId})
			c.authorize(ack.Header())
			_, err := c.events.AcknowledgeEvent(ackCtx, ack)
			cancel()
			if err != nil {
				log.Printf("Failed to acknowledge Connect Agent event: %v", err)
				continue
			}
			after = event.EventId
		}
		streamErr := stream.Err()
		timedOut := streamCtx.Err() != nil && ctx.Err() == nil
		_ = stream.Close()
		stopWatchdog()
		if timedOut {
			streamErr = errStreamIdleTimeout
		}
		// A subscription that delivered events was healthy; start the next
		// backoff from the base interval rather than from where the previous
		// failure streak left off.
		if received && !timedOut {
			retry.Reset()
		}
		if streamErr != nil && isUnsupported(streamErr) {
			return
		}
		if !retry.Wait(ctx, streamErr) {
			return
		}
	}
}

func (c *Client) runConfigUpdates(ctx context.Context) {
	var retry retryPolicy
	for ctx.Err() == nil {
		streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
		req := connect.NewRequest(&configv1.WatchDesiredConfigRequest{
			AgentId: c.agentIDValue(), AfterRevision: c.store.Current().Revision,
		})
		req.Header().Set(agentTrafficAccountingHeader, "v1")
		c.authorize(req.Header())
		stream, err := c.config.WatchDesiredConfig(streamCtx, req)
		if err != nil {
			timedOut := streamCtx.Err() != nil && ctx.Err() == nil
			stopWatchdog()
			if timedOut {
				err = errStreamIdleTimeout
			}
			if isUnsupported(err) {
				c.runConfigPolling(ctx)
				return
			}
			if !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		received := false
		for stream.Receive() {
			touch()
			received = true
			if stream.Msg().GetHeartbeat() {
				continue
			}
			desired := stream.Msg().Desired
			if desired == nil {
				continue
			}
			if err := c.applyDesiredConfig(ctx, desired); err != nil {
				log.Printf("Failed to apply streamed Connect config: %v", err)
			}
		}
		streamErr := stream.Err()
		timedOut := streamCtx.Err() != nil && ctx.Err() == nil
		_ = stream.Close()
		stopWatchdog()
		if timedOut {
			streamErr = errStreamIdleTimeout
		}
		if received && !timedOut {
			retry.Reset()
		}
		if streamErr != nil && isUnsupported(streamErr) {
			c.runConfigPolling(ctx)
			return
		}
		if ctx.Err() != nil || !retry.Wait(ctx, streamErr) {
			return
		}
	}
}

// runPrivilegedUpdates follows approval changes, including changes to the same revision.
func (c *Client) runPrivilegedUpdates(ctx context.Context) {
	var retry retryPolicy
	var sequence uint64
	for ctx.Err() == nil {
		streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
		req := connect.NewRequest(&configv1.WatchPrivilegedDeliveryRequest{
			AgentId: c.agentIDValue(), ProtocolVersion: 2, AfterSequence: sequence,
		})
		c.authorize(req.Header())
		stream, err := c.privileged.WatchPrivilegedDelivery(streamCtx, req)
		if err != nil {
			timedOut := streamCtx.Err() != nil && ctx.Err() == nil
			stopWatchdog()
			if timedOut {
				err = errStreamIdleTimeout
			}
			// A panel without the privileged track is not an error: it simply
			// never delivers these, and retrying forever would log noise on
			// every older deployment.
			if isUnsupported(err) || !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		progressed := false
		var applyErr error
		for stream.Receive() {
			touch()
			if stream.Msg().GetHeartbeat() {
				progressed = true
				continue
			}
			revision := stream.Msg().GetRevision()
			if revision == nil {
				continue
			}
			c.rememberAgentID(revision.GetAgentId())
			if err := c.recordPrivilegedRevision(ctx, revision); err != nil {
				log.Printf("Failed to apply privileged revision %d: %v", revision.GetRevision(), err)
				applyErr = err
				_ = stream.Close()
				break
			}
			sequence = stream.Msg().UpdateSequence
			progressed = true
		}
		streamErr := stream.Err()
		timedOut := streamCtx.Err() != nil && ctx.Err() == nil
		_ = stream.Close()
		stopWatchdog()
		if timedOut && applyErr == nil {
			streamErr = errStreamIdleTimeout
		}
		if progressed && applyErr == nil && !timedOut {
			retry.Reset()
		}
		if applyErr == nil && streamErr != nil && isUnsupported(streamErr) {
			return
		}
		waitErr := streamErr
		if applyErr != nil {
			waitErr = applyErr
		}
		if ctx.Err() != nil || !retry.Wait(ctx, waitErr) {
			return
		}
	}
}

func (c *Client) runConfigPolling(ctx context.Context) {
	for ctx.Err() == nil {
		timer := time.NewTimer(configPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if err := c.SyncConfig(ctx); err != nil {
			log.Printf("Failed to poll Connect config compatibility endpoint: %v", err)
		}
	}
}

func (c *Client) publishAgentEvent(parent context.Context, eventType agentv1.AgentEventType, message string) error {
	ctx, cancel := context.WithTimeout(parent, requestDeadline)
	defer cancel()
	req := connect.NewRequest(&agentv1.PublishEventRequest{Event: &agentv1.AgentEvent{
		AgentId: c.agentIDValue(), EventId: uuid.NewString(), OccurredAt: timestamppb.Now(), Type: eventType, Message: message,
	}})
	c.authorize(req.Header())
	_, err := c.events.PublishEvent(ctx, req)
	return err
}

func (c *Client) runExecutions(ctx context.Context) {
	semaphore := make(chan struct{}, 4)
	var jobs sync.Map
	var retry retryPolicy
	for ctx.Err() == nil {
		if !waitForCapability(ctx, capability.ExecutionAllowed) {
			continue
		}
		streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
		req := connect.NewRequest(&execv1.LeaseExecutionRequest{AgentId: c.agentIDValue()})
		c.authorize(req.Header())
		stream, err := c.execution.LeaseExecution(streamCtx, req)
		if err != nil {
			timedOut := streamCtx.Err() != nil && ctx.Err() == nil
			stopWatchdog()
			if timedOut {
				err = errStreamIdleTimeout
			}
			if isUnsupported(err) || !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		received := false
		for stream.Receive() {
			touch()
			received = true
			message := stream.Msg()
			if message.GetHeartbeat() {
				continue
			}
			if cancellation := message.Cancellation; cancellation != nil {
				if value, ok := jobs.Load(cancellation.ExecutionId); ok {
					value.(context.CancelFunc)()
				}
				continue
			}
			assignment := message.Assignment
			if assignment == nil || assignment.Execution == nil || assignment.Envelope == nil {
				continue
			}
			if ok, _ := capability.ExecutionAllowed(); !ok {
				continue
			}
			spec, err := c.verifyExecutionAssignment(assignment)
			if err != nil {
				log.Printf("Rejecting execution %s signature/nonce: %v", assignment.Execution.ExecutionId, err)
				reportCtx, reportCancel := context.WithTimeout(context.WithoutCancel(ctx), requestDeadline)
				code := int32(-1)
				_, _ = c.reportExecutionEvent(reportCtx, &execv1.ExecutionEvent{
					ExecutionId: assignment.Execution.ExecutionId,
					Sequence:    1,
					OccurredAt:  timestamppb.Now(),
					State:       commonv1.OperationState_OPERATION_STATE_FAILED,
					ExitCode:    &code,
					Error: &commonv1.ErrorDetail{
						Code:    "SIGNATURE_VERIFICATION_FAILED",
						Message: err.Error(),
					},
				})
				reportCancel()
				continue
			}
			executionID := assignment.Execution.ExecutionId
			jobParent, jobCancel := context.WithCancel(ctx)
			if _, loaded := jobs.LoadOrStore(executionID, context.CancelFunc(jobCancel)); loaded {
				jobCancel()
				continue
			}
			go func() {
				defer jobs.Delete(executionID)
				defer jobCancel()
				select {
				case semaphore <- struct{}{}:
					defer func() { <-semaphore }()
				case <-jobParent.Done():
					if ctx.Err() == nil {
						reportCtx, reportCancel := context.WithTimeout(context.WithoutCancel(ctx), requestDeadline)
						code := int32(-1)
						_, _ = c.reportExecutionEvent(reportCtx, &execv1.ExecutionEvent{
							ExecutionId: executionID, Sequence: 1, OccurredAt: timestamppb.Now(),
							State: commonv1.OperationState_OPERATION_STATE_CANCELLED, ExitCode: &code,
						})
						reportCancel()
					}
					return
				}
				if err := c.executeAssignment(jobParent, assignment, spec); err != nil && ctx.Err() == nil {
					log.Printf("Connect execution %s failed: %v", executionID, err)
				}
			}()
		}
		streamErr := stream.Err()
		timedOut := streamCtx.Err() != nil && ctx.Err() == nil
		_ = stream.Close()
		stopWatchdog()
		if timedOut {
			streamErr = errStreamIdleTimeout
		}
		if received && !timedOut {
			retry.Reset()
		}
		if streamErr != nil && isUnsupported(streamErr) {
			return
		}
		if !retry.Wait(ctx, streamErr) {
			return
		}
	}
}

func (c *Client) verifyExecutionAssignment(assignment *execv1.ExecutionAssignment) (*execv1.ExecutionSpec, error) {
	if assignment == nil {
		return nil, errors.New("nil execution assignment")
	}
	envelope := assignment.GetEnvelope()
	if envelope == nil {
		return nil, errors.New("the panel sent an execution assignment without a SignedEnvelope")
	}
	identity, ok := c.identity()
	if !ok || len(identity.ControlPlaneKeys) == 0 {
		return nil, errors.New("no panel signing keys are pinned; cannot verify signed execution assignment")
	}
	if identity.AgentID == "" {
		identity.AgentID = c.agentIDValue()
	}
	verifier := signing.New(identity, c.replayGuard)
	instruction, err := verifier.Verify(envelope)
	if err != nil {
		return nil, fmt.Errorf("verify execution envelope: %w", err)
	}
	if instruction.InstructionType != "exec:v1" && instruction.InstructionType != "exec:identity:v1" {
		return nil, fmt.Errorf("the signature authorizes %q, not an execution instruction (exec:v1)", instruction.InstructionType)
	}
	var spec execv1.ExecutionSpec
	if err := proto.Unmarshal(instruction.Body, &spec); err != nil {
		return nil, fmt.Errorf("unmarshal execution spec from signed instruction body: %w", err)
	}
	return &spec, nil
}

func (c *Client) executeAssignment(parent context.Context, assignment *execv1.ExecutionAssignment, spec *execv1.ExecutionSpec) error {
	timeout := 5 * time.Minute
	if spec.Timeout != nil && spec.Timeout.CheckValid() == nil && spec.Timeout.AsDuration() > 0 {
		timeout = spec.Timeout.AsDuration()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var sequence uint64
	report := func(event *execv1.ExecutionEvent) error {
		candidate := sequence + 1
		event.ExecutionId = assignment.Execution.ExecutionId
		event.Sequence = candidate
		event.OccurredAt = timestamppb.Now()
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			chunkCtx, chunkCancel := context.WithTimeout(ctx, 5*time.Second)
			var accepted uint64
			accepted, err = c.reportExecutionEvent(chunkCtx, event)
			chunkCancel()
			if err == nil {
				sequence = max(candidate, accepted)
				return nil
			}
			if ctx.Err() != nil {
				break
			}
			timer := time.NewTimer(150 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		return err
	}
	if err := report(&execv1.ExecutionEvent{State: commonv1.OperationState_OPERATION_STATE_RUNNING}); err != nil {
		return err
	}
	exitCode, runErr := server.RunTypedExecution(ctx, spec, func(output server.ExecutionOutput) error {
		return report(&execv1.ExecutionEvent{State: commonv1.OperationState_OPERATION_STATE_RUNNING, Stream: output.Stream, Output: output.Data})
	})
	state := commonv1.OperationState_OPERATION_STATE_SUCCEEDED
	var detail *commonv1.ErrorDetail
	if runErr != nil {
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			state = commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED
		case errors.Is(ctx.Err(), context.Canceled):
			state = commonv1.OperationState_OPERATION_STATE_CANCELLED
		default:
			state = commonv1.OperationState_OPERATION_STATE_FAILED
		}
		detail = &commonv1.ErrorDetail{Code: state.String(), Message: runErr.Error()}
	}
	code := int32(exitCode)
	terminalCtx, terminalCancel := context.WithTimeout(context.WithoutCancel(parent), requestDeadline)
	defer terminalCancel()
	event := &execv1.ExecutionEvent{State: state, ExitCode: &code, Error: detail}
	for attempt := 0; attempt < 3; attempt++ {
		candidate := sequence + 1
		event.ExecutionId = assignment.Execution.ExecutionId
		event.Sequence = candidate
		event.OccurredAt = timestamppb.Now()
		accepted, err := c.reportExecutionEvent(terminalCtx, event)
		if err == nil {
			sequence = max(candidate, accepted)
			return nil
		}
		if terminalCtx.Err() != nil {
			return err
		}
	}
	return errors.New("failed to report terminal execution state")
}

func (c *Client) reportExecutionEvent(parent context.Context, event *execv1.ExecutionEvent) (uint64, error) {
	ctx, cancel := context.WithTimeout(parent, requestDeadline)
	defer cancel()
	req := connect.NewRequest(&execv1.ReportExecutionEventRequest{AgentId: c.agentIDValue(), Event: event})
	c.authorize(req.Header())
	response, err := c.execution.ReportExecutionEvent(ctx, req)
	if err != nil {
		return 0, err
	}
	return response.Msg.AcceptedSequence, nil
}

func (c *Client) runRemoteSessions(ctx context.Context) {
	semaphore := make(chan struct{}, 4)
	var retry retryPolicy
	for ctx.Err() == nil {
		if !waitForCapability(ctx, capability.WebSSHAllowed) {
			continue
		}
		streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
		req := connect.NewRequest(&websshv1.LeaseSessionsRequest{AgentId: c.agentIDValue()})
		c.authorize(req.Header())
		req.Header().Set("X-Komari-Workspace-Identity", "v1")
		stream, err := c.webssh.LeaseSessions(streamCtx, req)
		if err != nil {
			timedOut := streamCtx.Err() != nil && ctx.Err() == nil
			stopWatchdog()
			if timedOut {
				err = errStreamIdleTimeout
			}
			if isUnsupported(err) || !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		received := false
		for stream.Receive() {
			touch()
			received = true
			assignment := stream.Msg().Assignment
			if assignment == nil {
				continue
			}
			if ok, _ := capability.WebSSHAllowed(); !ok {
				continue
			}
			select {
			case semaphore <- struct{}{}:
				go func() {
					defer func() { <-semaphore }()
					if err := c.attachRemoteSession(ctx, assignment); err != nil && ctx.Err() == nil {
						log.Printf("Remote session failed: %v", err)
					}
				}()
			case <-ctx.Done():
				_ = stream.Close()
				stopWatchdog()
				return
			}
		}
		streamErr := stream.Err()
		timedOut := streamCtx.Err() != nil && ctx.Err() == nil
		_ = stream.Close()
		stopWatchdog()
		if timedOut {
			streamErr = errStreamIdleTimeout
		}
		if received && !timedOut {
			retry.Reset()
		}
		if streamErr != nil && isUnsupported(streamErr) {
			return
		}
		if !retry.Wait(ctx, streamErr) {
			return
		}
	}
}

func (c *Client) attachRemoteSession(ctx context.Context, assignment *websshv1.SessionAssignment) error {
	if assignment.LeaseExpiresAt == nil || !assignment.LeaseExpiresAt.IsValid() || !time.Now().Before(assignment.LeaseExpiresAt.AsTime()) {
		return errors.New("terminal assignment lease expired")
	}
	body := proto.CloneOf(assignment)
	body.Envelope = nil
	if err := c.verifyAgentControl(assignment.GetEnvelope(), body, "", c.replayGuard); err != nil {
		return fmt.Errorf("verify terminal assignment: %w", err)
	}
	startupAt := time.Now()
	log.Printf("WebSSH session=%s stage=assignment-received", assignment.SessionId)
	cols, rows := 80, 24
	if assignment.Size != nil {
		cols, rows = int(assignment.Size.Columns), int(assignment.Size.Rows)
	}
	pty, err := terminal.OpenSessionAs(cols, rows, assignment.GetSystemUser(), assignment.GetShell(), assignment.GetWorkingDirectory())
	if err != nil {
		failedCtx, failedCancel := context.WithTimeout(ctx, requestDeadline)
		defer failedCancel()
		failed := c.terminalAttachClient().AttachSession(failedCtx)
		c.authorize(failed.RequestHeader())
		failed.RequestHeader().Set("X-Komari-Workspace-Identity", "v1")
		if attachErr := failed.Send(&websshv1.AttachSessionRequest{Message: &websshv1.AttachSessionRequest_Attach{Attach: &websshv1.AgentSessionAttach{AgentId: c.agentIDValue(), AssignmentId: assignment.AssignmentId, SessionId: assignment.SessionId}}}); attachErr == nil {
			_ = failed.Send(&websshv1.AttachSessionRequest{Message: &websshv1.AttachSessionRequest_Event{Event: &websshv1.AgentSessionEvent{Sequence: 1, Event: &websshv1.AgentSessionEvent_Closed{Closed: &websshv1.SessionClosed{SessionId: assignment.SessionId, Reason: websshv1.CloseReason_CLOSE_REASON_FAILED, ClosedAt: timestamppb.Now()}}}}})
		}
		_ = failed.CloseRequest()
		_ = failed.CloseResponse()
		return err
	}
	log.Printf("WebSSH session=%s stage=pty-open elapsed=%s", assignment.SessionId, time.Since(startupAt).Round(time.Millisecond))
	defer pty.Close()
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	accountAllowed := pty.Allowed
	go capability.CancelOnRevocation(sessionCtx, cancel, accountAllowed)
	until := time.Now().Add(30 * time.Second)
	if assignment.LeaseExpiresAt != nil {
		until = assignment.LeaseExpiresAt.AsTime()
	}
	stream := newResumableTerminal(sessionCtx, cancel, until, assignment.SessionId, func(attempt context.Context, after uint64) (terminalConnection, error) {
		challenge := make([]byte, 32)
		if _, err := rand.Read(challenge); err != nil {
			return nil, err
		}
		connection := c.terminalAttachClient().AttachSession(attempt)
		c.authorize(connection.RequestHeader())
		connection.RequestHeader().Set("X-Komari-Workspace-Identity", "v1")
		err := connection.Send(&websshv1.AttachSessionRequest{Message: &websshv1.AttachSessionRequest_Attach{Attach: &websshv1.AgentSessionAttach{AgentId: c.agentIDValue(), AssignmentId: assignment.AssignmentId, SessionId: assignment.SessionId, AfterCommandSequence: after, Resumable: true, Challenge: challenge}}})
		return &signedTerminalConnection{terminalConnection: connection, client: c, assignment: assignment, challenge: challenge}, err
	})
	defer stream.close()
	return runRemoteTerminal(sessionCtx, cancel, stream, pty, assignment.SessionId, startupAt, accountAllowed)
}

func isUnsupported(err error) bool {
	var connectErr *connect.Error
	return errors.As(err, &connectErr) && connectErr.Code() == connect.CodeUnimplemented
}

func (c *Client) runPingProbes(ctx context.Context) {
	var retry retryPolicy
	for ctx.Err() == nil {
		leaseCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		req := connect.NewRequest(&networkv1.LeasePingProbeRequest{AgentId: c.agentIDValue()})
		c.authorize(req.Header())
		response, err := c.network.LeasePingProbe(leaseCtx, req)
		cancel()
		if err != nil {
			if isUnsupported(err) {
				return
			}
			if !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		retry.Reset()
		assignment := response.Msg.Assignment
		if assignment == nil {
			// A lease normally long-polls. If a proxy or server returns an empty
			// lease immediately, avoid turning it into a busy request loop.
			if !retry.Wait(ctx, nil) {
				return
			}
			continue
		}
		body := proto.CloneOf(assignment)
		body.Envelope = nil
		if err := c.verifyAgentControl(assignment.GetEnvelope(), body, "", c.replayGuard); err != nil {
			log.Printf("Rejected ping assignment: %v", err)
			if !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		timeout := 3 * time.Second
		if assignment.Timeout != nil {
			if err := assignment.Timeout.CheckValid(); err == nil && assignment.Timeout.AsDuration() > 0 {
				timeout = assignment.Timeout.AsDuration()
			}
		}
		latency := server.ProbePing(assignment.Protocol, assignment.Target, timeout)
		reportCtx, reportCancel := context.WithTimeout(ctx, requestDeadline)
		report := connect.NewRequest(&networkv1.SubmitPingProbeResultRequest{
			AgentId: c.agentIDValue(), AssignmentId: assignment.AssignmentId, TaskId: assignment.TaskId,
			Protocol: assignment.Protocol, LatencyMs: latency, FinishedAt: timestamppb.Now(),
		})
		c.authorize(report.Header())
		_, reportErr := c.network.SubmitPingProbeResult(reportCtx, report)
		reportCancel()
		if reportErr != nil {
			log.Printf("Failed to submit ping result: %v", reportErr)
		}
	}
}

func (c *Client) runReturnRouteProbes(ctx context.Context) {
	var retry retryPolicy
	for ctx.Err() == nil {
		leaseCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		req := connect.NewRequest(&networkv1.LeaseReturnRouteProbeRequest{AgentId: c.agentIDValue()})
		c.authorize(req.Header())
		response, err := c.network.LeaseReturnRouteProbe(leaseCtx, req)
		cancel()
		if err != nil {
			if isUnsupported(err) {
				return
			}
			if !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		retry.Reset()
		assignment := response.Msg.Assignment
		if assignment == nil {
			if !retry.Wait(ctx, nil) {
				return
			}
			continue
		}
		body := proto.CloneOf(assignment)
		body.Envelope = nil
		if err := c.verifyAgentControl(assignment.GetEnvelope(), body, "", c.replayGuard); err != nil {
			log.Printf("Rejected return-route assignment: %v", err)
			if !retry.Wait(ctx, err) {
				return
			}
			continue
		}
		hops, probeErr := server.ProbeReturnRoute(ctx, assignment)
		result := &networkv1.SubmitReturnRouteProbeResultRequest{
			AgentId: c.agentIDValue(), AssignmentId: assignment.AssignmentId, TaskId: assignment.TaskId,
			Hops: hops, FinishedAt: timestamppb.Now(),
		}
		if probeErr != nil {
			result.Error = probeErr.Error()
		}
		reportCtx, reportCancel := context.WithTimeout(ctx, requestDeadline)
		report := connect.NewRequest(result)
		c.authorize(report.Header())
		_, reportErr := c.network.SubmitReturnRouteProbeResult(reportCtx, report)
		reportCancel()
		if reportErr != nil {
			log.Printf("Failed to submit return route result: %v", reportErr)
		}
	}
}

// waitRetry paces a single one-off retry at the operator's reconnect interval
// with jitter. Loops that can fail repeatedly own a retryPolicy instead, so
// their delay grows and they honour a server's Retry-After.
func waitRetry(ctx context.Context) bool {
	timer := time.NewTimer(jitter(baseInterval()))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *Client) SubmitMetrics(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, requestDeadline)
	defer cancel()
	report := monitoring.CollectReport()
	req := connect.NewRequest(&metricsv1.SubmitMetricsRequest{AgentId: c.agentIDValue(), Sequence: c.sequence.Add(1), Points: report.Metrics(time.Now().UTC())})
	c.authorize(req.Header())
	response, err := c.metrics.SubmitMetrics(ctx, req)
	if err == nil {
		c.advanceSequence(response.Msg.AcceptedSequence)
		c.logGPUAcceptance(req.Msg, response.Msg.AcceptedSequence, response.Msg.AcceptedPoints)
	}
	return err
}

// Log the first acknowledged GPU batch only. This distinguishes successful
// collection from actual panel acceptance without logging every sample.
func (c *Client) logGPUAcceptance(batch *metricsv1.SubmitMetricsRequest, acceptedSequence uint64, acceptedPoints uint32) {
	if acceptedSequence < batch.Sequence || int(acceptedPoints) != len(batch.Points) {
		return
	}
	devices := make(map[string]struct{})
	for _, point := range batch.Points {
		if point.Metric == "gpu.device.usage" && point.Labels["device_index"] != "" {
			devices[point.Labels["device_index"]] = struct{}{}
		}
	}
	if len(devices) > 0 {
		c.gpuAccepted.Do(func() {
			log.Printf("GPU metrics accepted by panel: devices=%d points=%d", len(devices), acceptedPoints)
		})
	}
}

func (c *Client) advanceSequence(accepted uint64) {
	for {
		current := c.sequence.Load()
		if accepted <= current || c.sequence.CompareAndSwap(current, accepted) {
			return
		}
	}
}

var metricStreamAckTimeout = streamIdleTimeout

func (c *Client) runMetricStream(ctx context.Context) error {
	var pending *metricsv1.SubmitMetricsRequest
	var streamRetry retryPolicy
	infoInterval := time.Duration(max(flags_pkg.GlobalConfig.InfoReportInterval, 1)) * time.Minute
	nextInfoReport := time.Now().Add(infoInterval)
	for ctx.Err() == nil {
		streamCtx, cancelStream := context.WithCancel(ctx)
		var timedOut atomic.Bool
		stream := c.metrics.StreamMetrics(streamCtx)
		c.authorize(stream.RequestHeader())
		var streamErr error
		var ackTimedOut bool
		consecutiveReportServerErrors := 0
		var reportRetryAfter time.Time
		for ctx.Err() == nil {
			if pending == nil {
				report := monitoring.CollectReport()
				pending = &metricsv1.SubmitMetricsRequest{
					AgentId:  c.agentIDValue(),
					Sequence: c.sequence.Add(1),
					Points:   report.Metrics(time.Now().UTC()),
				}
			}
			ackTimer := time.AfterFunc(metricStreamAckTimeout, func() {
				timedOut.Store(true)
				cancelStream()
			})
			if err := stream.Send(&metricsv1.StreamMetricsRequest{Batch: pending}); err != nil {
				_, receiveErr := stream.Receive()
				stopped := ackTimer.Stop()
				if receiveErr != nil {
					streamErr = receiveErr
				} else {
					streamErr = err
				}
				ackTimedOut = (!stopped && timedOut.Load()) && (errors.Is(streamErr, context.Canceled) || connect.CodeOf(streamErr) == connect.CodeCanceled)
				break
			}
			ack, err := stream.Receive()
			stopped := ackTimer.Stop()
			if err != nil {
				streamErr = err
				ackTimedOut = (!stopped && timedOut.Load()) && (errors.Is(streamErr, context.Canceled) || connect.CodeOf(streamErr) == connect.CodeCanceled)
				break
			}
			if ack.AcceptedSequence < pending.Sequence {
				streamErr = fmt.Errorf("metrics ACK sequence %d is behind sent sequence %d", ack.AcceptedSequence, pending.Sequence)
				break
			}
			c.advanceSequence(ack.AcceptedSequence)
			c.logGPUAcceptance(pending, ack.AcceptedSequence, ack.AcceptedPoints)
			// The stream is delivering. A later interruption starts its backoff
			// from the base interval rather than from an earlier failure streak.
			streamRetry.Reset()
			pending = nil
			if (!stopped && timedOut.Load()) || streamCtx.Err() != nil {
				ackTimedOut = true
				streamErr = errStreamIdleTimeout
				break
			}
			now := time.Now()
			if !now.Before(reportRetryAfter) && c.infoReportDue(now, nextInfoReport) {
				if reportErr := c.SubmitReport(ctx); reportErr != nil {
					if (isServerTransient(reportErr) || isRateLimited(reportErr)) && consecutiveReportServerErrors < 5 {
						consecutiveReportServerErrors++
						logTransientRejection("basic info report", reportErr)
						delay := jitter(backoffDelay(2*time.Second, 30*time.Second, consecutiveReportServerErrors))
						if hint, ok := retryAfterHint(reportErr); ok {
							delay = jitter(hint)
						}
						reportRetryAfter = time.Now().Add(delay)
					} else {
						streamErr = reportErr
						break
					}
				} else {
					consecutiveReportServerErrors = 0
					reportRetryAfter = time.Time{}
					nextInfoReport = time.Now().Add(infoInterval)
				}
			}
			interval := runtimeconfig.Current().ReportInterval
			if interval <= 0 {
				interval = 3 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-streamCtx.Done():
				timer.Stop()
				if ctx.Err() != nil {
					streamErr = ctx.Err()
				} else if timedOut.Load() {
					ackTimedOut = true
					streamErr = errStreamIdleTimeout
				} else {
					streamErr = streamCtx.Err()
				}
			case <-timer.C:
			}
			if streamErr != nil {
				break
			}
		}
		cancelStream()
		_ = stream.CloseRequest()
		_ = stream.CloseResponse()
		if ackTimedOut && ctx.Err() == nil {
			streamErr = errStreamIdleTimeout
		}
		if ctx.Err() != nil {
			return nil
		}
		if isUnsupported(streamErr) {
			return c.runUnaryMetricLoop(ctx)
		}
		if streamErr != nil {
			// A restarted panel can acknowledge metrics before it knows our capabilities.
			nextInfoReport = time.Time{}
			log.Printf("Connect metrics stream interrupted: %v", streamErr)
		}
		if !streamRetry.Wait(ctx, streamErr) {
			return nil
		}
	}
	return nil
}

func (c *Client) runUnaryMetricLoop(ctx context.Context) error {
	infoInterval := time.Duration(max(flags_pkg.GlobalConfig.InfoReportInterval, 1)) * time.Minute
	var nextInfoReport time.Time
	var retry retryPolicy
	consecutiveServerErrors := 0
	for {
		if err := c.SubmitMetrics(ctx); err != nil {
			nextInfoReport = time.Time{}
			if permanentCredentialRejection(err) {
				log.Printf("[FATAL] The enrollment service rejected refresh credentials. Stopping all probes and polling. Please re-enroll via 'komari-agent login'")
				c.cancelProbes()
				return classify(err)
			}
			if isAuthRejection(err) {
				oldToken := c.tokenValue()
				if refreshErr := c.refreshCredentials(ctx, oldToken); refreshErr != nil {
					log.Printf("Credential refresh failed after auth rejection: %v", refreshErr)
					if permanentCredentialRejection(refreshErr) {
						log.Printf("[FATAL] The enrollment service rejected refresh credentials. Stopping all probes and polling.")
						c.cancelProbes()
						return classify(refreshErr)
					}
					if errors.Is(refreshErr, context.Canceled) {
						return classify(refreshErr)
					}
					if c.credentialStore == nil || !c.credentialStore.Enrolled() {
						return classify(err)
					}
				} else {
					if err := c.SubmitMetrics(ctx); err == nil {
						consecutiveServerErrors = 0
						retry.Reset()
						goto metricsDone
					}
				}
			}
			if !isTransientRejection(err) {
				if isServerTransient(err) && consecutiveServerErrors < 5 {
					consecutiveServerErrors++
					logTransientRejection("metric submission", err)
					if !retry.Wait(ctx, err) {
						return nil
					}
					continue
				}
				return classify(err)
			}
			logTransientRejection("metric submission", err)
			if !retry.Wait(ctx, err) {
				return nil
			}
			continue
		}
		consecutiveServerErrors = 0
	metricsDone:
		if c.infoReportDue(time.Now(), nextInfoReport) {
			if err := c.SubmitReport(ctx); err != nil {
				if permanentCredentialRejection(err) {
					log.Printf("[FATAL] The enrollment service rejected refresh credentials. Stopping all probes and polling. Please re-enroll via 'komari-agent login'")
					c.cancelProbes()
					return classify(err)
				}
				if isAuthRejection(err) {
					oldToken := c.tokenValue()
					if refreshErr := c.refreshCredentials(ctx, oldToken); refreshErr != nil {
						log.Printf("Credential refresh failed after auth rejection: %v", refreshErr)
						if permanentCredentialRejection(refreshErr) {
							log.Printf("[FATAL] The enrollment service rejected refresh credentials. Stopping all probes and polling.")
							c.cancelProbes()
							return classify(refreshErr)
						}
						if errors.Is(refreshErr, context.Canceled) {
							return classify(refreshErr)
						}
						if c.credentialStore == nil || !c.credentialStore.Enrolled() {
							return classify(err)
						}
					} else {
						if err := c.SubmitReport(ctx); err == nil {
							consecutiveServerErrors = 0
							nextInfoReport = time.Now().Add(infoInterval)
							retry.Reset()
							goto reportDone
						}
					}
				}
				if !isTransientRejection(err) {
					if isServerTransient(err) && consecutiveServerErrors < 5 {
						consecutiveServerErrors++
						logTransientRejection("basic info report", err)
						if !retry.Wait(ctx, err) {
							return nil
						}
						continue
					}
					return classify(err)
				}
				logTransientRejection("basic info report", err)
				if !retry.Wait(ctx, err) {
					return nil
				}
				continue
			}
			consecutiveServerErrors = 0
			nextInfoReport = time.Now().Add(infoInterval)
		}
	reportDone:
		retry.Reset()
		interval := runtimeconfig.Current().ReportInterval
		if interval <= 0 {
			interval = 3 * time.Second
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// logTransientRejection reports a rejection or network failure the Agent is riding out,
// naming the reason so an operator reading Agent logs can tell rate limits, auth errors,
// and transport interruptions apart.
func logTransientRejection(what string, err error) {
	switch {
	case isRateLimited(err):
		log.Printf("Panel is rate limiting %s; backing off: %v", what, err)
	case isAuthRejection(err):
		log.Printf("Panel rejected %s credential; backing off pending token recovery: %v", what, err)
	default:
		log.Printf("Panel %s transport failure; backing off: %v", what, err)
	}
}

func (c *Client) SubmitReport(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, requestDeadline)
	defer cancel()
	report := monitoring.CollectReport().Proto(c.agentIDValue(), c.sequence.Add(1))
	report.Metadata.Installation = installation.Observe(c.cfg, c.startupID, report.Metadata.GetCapabilities().GetPrivilegeMode())
	if report.Metadata.Capabilities != nil {
		report.Metadata.Capabilities.QgaAuditAuthorized = c.qgaConsented()
		report.Metadata.Capabilities.TrafficMonitoring = c.trafficMonitoringStatus()
	}
	req := connect.NewRequest(&reportv1.SubmitReportRequest{Report: report})
	c.authorize(req.Header())
	_, err := c.report.SubmitReport(ctx, req)
	if err == nil {
		c.reportedTrafficMonitoring.Store(report.Metadata.GetCapabilities().GetTrafficMonitoring())
		c.reportedUpgradeReadiness.Store(report.Metadata.GetInstallation().GetPanelUpgrade())
		c.lastReadinessCheckAt.Store(time.Now().UnixNano())
		c.writePanelConnectedMarker()
	}
	return err
}

var (
	readinessCheckIntervalNotReady = 15 * time.Second
	readinessCheckIntervalReady    = 60 * time.Second
	observeUpgradeReadinessFn      = installation.ObservePanelUpgradeReadiness
)

func (c *Client) infoReportDue(now, nextInfoReport time.Time) bool {
	return !now.Before(nextInfoReport) || c.trafficMonitoringReportPending() || c.panelUpgradeReadinessReportPending()
}

// panelUpgradeReadinessReportPending triggers an out-of-band SubmitReport
// shortly after an operator fixes timer/trust issues so the panel unblocks
// within ~15s instead of waiting for the 5-minute basic-info cycle.
func (c *Client) panelUpgradeReadinessReportPending() bool {
	prev := c.reportedUpgradeReadiness.Load()
	if prev == nil {
		return false
	}
	interval := readinessCheckIntervalReady
	if !prev.GetReady() {
		interval = readinessCheckIntervalNotReady
	}
	now := time.Now().UnixNano()
	if last := c.lastReadinessCheckAt.Load(); last != 0 && now-last < int64(interval) {
		return false
	}
	c.lastReadinessCheckAt.Store(now)
	cur := observeUpgradeReadinessFn(c.cfg)
	if cur == nil {
		return false
	}
	return cur.GetReady() != prev.GetReady() || cur.GetReason() != prev.GetReason()
}

const (
	panelConnectedMarkerFile     = "panel-connected.json"
	panelConnectedMarkerInterval = 5 * time.Minute
)

type panelConnectedMarker struct {
	PID         int    `json:"pid"`
	StartupID   string `json:"startup_id"`
	Version     string `json:"version"`
	ConnectedAt string `json:"connected_at"`
}

func (c *Client) writePanelConnectedMarker() {
	now := time.Now().UnixNano()
	if last := c.lastConnectedMarkerAt.Load(); last != 0 && now-last < int64(panelConnectedMarkerInterval) {
		return
	}
	runtimePath := ""
	if c.cfg != nil {
		runtimePath = strings.TrimSpace(c.cfg.RuntimeStateFile)
	}
	if runtimePath == "" {
		runtimePath = runtimeconfig.DefaultStatePath()
	}
	if runtimePath == "" {
		return
	}
	dir := filepath.Dir(runtimePath)
	marker := panelConnectedMarker{
		PID:         os.Getpid(),
		StartupID:   c.startupID,
		Version:     update.CurrentVersion,
		ConnectedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".panel-connected-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpName, filepath.Join(dir, panelConnectedMarkerFile)); err != nil {
		return
	}
	c.lastConnectedMarkerAt.Store(now)
	ok = true
}

// Report status changes on the next metrics cycle without shortening the
// ordinary basic-info reporting interval for nodes with a steady status.
func (c *Client) trafficMonitoringReportPending() bool {
	current := c.trafficMonitoring.Load()
	previous := c.reportedTrafficMonitoring.Load()
	return current != nil && (current.State != previous.GetState() || current.InterfaceName != previous.GetInterfaceName() ||
		current.Sampler != previous.GetSampler() || current.ReasonCode != previous.GetReasonCode())
}

func (c *Client) SyncConfig(parent context.Context) error {
	c.runtimeSyncMu.Lock()
	defer c.runtimeSyncMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, configDeadline)
	defer cancel()
	after := c.store.Current().Revision
	if !c.runtimeReconciled {
		// Revision equality from a persisted file is not a current-startup ACK.
		after = 0
	}
	req := connect.NewRequest(&configv1.GetDesiredConfigRequest{AgentId: c.agentIDValue(), AppliedRevision: after})
	req.Header().Set(agentTrafficAccountingHeader, "v1")
	c.authorize(req.Header())
	response, err := c.config.GetDesiredConfig(ctx, req)
	if err != nil {
		return err
	}
	c.useDuplexGRPC.Store(response.Header().Get(agentDuplexProtocolHeader) == "grpc")
	if response.Msg.Desired == nil {
		return nil
	}
	c.rememberAgentID(response.Msg.Desired.AgentId)
	if err := c.applyDesiredConfig(parent, response.Msg.Desired); err != nil {
		return err
	}
	c.runtimeReconciled = true
	return nil
}

func (c *Client) terminalAttachClient() websshv1connect.WebSSHServiceClient {
	if c.useDuplexGRPC.Load() {
		return c.websshGRPC
	}
	return c.webssh
}

func (c *Client) fileAttachClient() filev1connect.FileServiceClient {
	if c.useDuplexGRPC.Load() {
		return c.filesGRPC
	}
	return c.files
}

func evidenceInbox() string {
	if directory := flags_pkg.GlobalConfig.TrafficEvidenceInbox; directory != "" {
		return directory
	}
	return os.Getenv("KOMARI_TRAFFIC_EVIDENCE_INBOX")
}

func (c *Client) applyDesiredConfig(parent context.Context, desired *configv1.DesiredConfig) error {
	if desired == nil {
		return nil
	}
	c.rememberAgentID(desired.AgentId)
	ack := &configv1.AcknowledgeConfigRequest{AgentId: c.agentIDValue(), Revision: desired.Revision, Status: configv1.ConfigApplyStatus_CONFIG_APPLY_STATUS_APPLIED, FinishedAt: timestamppb.Now()}
	payload, err := proto.Marshal(ack)
	if err != nil {
		return err
	}
	_, applyErr := c.store.ApplyWithReceipt(desired, payload)
	if applyErr != nil {
		log.Printf("Runtime configuration revision %d rejected: %v", desired.Revision, applyErr)
		ack.Status = configv1.ConfigApplyStatus_CONFIG_APPLY_STATUS_REJECTED
		ack.Errors = []*commonv1.ErrorDetail{{Code: "CONFIG_REJECTED", Message: applyErr.Error()}}
		payload, err = proto.Marshal(ack)
		if err != nil {
			return err
		}
		if err = c.store.QueueReceipt(payload); err != nil {
			return err
		}
	}
	if err := c.flushReceipts(parent); err != nil {
		return err
	}
	if applyErr == nil {
		log.Printf("Runtime configuration revision %d validated against panel snapshot and loaded", desired.Revision)
	}
	return nil
}

func (c *Client) authorize(headers http.Header) {
	if identity, ok := c.identity(); ok && identity.Algorithm() == signatures.MLDSA65 {
		requestheaders.ApplyAgentAuthentication(headers, c.tokenValue(), "", "")
		return
	}
	requestheaders.ApplyAgentAuthentication(headers, c.tokenValue(), flags_pkg.GlobalConfig.CFAccessClientID, flags_pkg.GlobalConfig.CFAccessClientSecret)
}

func connectBaseURL(endpoint string) (string, error) {
	value := strings.TrimSpace(endpoint)
	if value == "" {
		return "", errors.New("Connect endpoint is required")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("invalid Connect endpoint %q", endpoint)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if permanentCredentialRejection(err) {
		return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
	}
	var connectErr *connect.Error
	if errors.As(err, &connectErr) {
		switch connectErr.Code() {
		case connect.CodeUnavailable, connect.CodeUnimplemented:
			return fmt.Errorf("%w: %v", ErrLegacyFallback, err)
		default:
			return err
		}
	}
	var urlErr *url.Error
	var networkErr net.Error
	if errors.As(err, &urlErr) || errors.As(err, &networkErr) {
		return fmt.Errorf("%w: %v", ErrLegacyFallback, err)
	}
	return err
}
