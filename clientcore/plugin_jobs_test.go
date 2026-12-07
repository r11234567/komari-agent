package clientcore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	"github.com/komari-monitor/komari-agent/core/signing"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1/pluginjobv1connect"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPluginStreamRefreshWaitsForAnActiveReport(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	refresh := &pluginStreamRefresh{cancel: cancel}
	if !refresh.begin() {
		t.Fatal("initial job was rejected")
	}
	refresh.changed()
	if ctx.Err() != nil {
		t.Fatal("capability change interrupted an active job")
	}
	refresh.end()
	if !errors.Is(context.Cause(ctx), errPluginCapabilitiesChanged) || refresh.begin() {
		t.Fatal("changed capabilities must be announced before running another job")
	}
}

func TestPolicyPluginLeaseUsesPinnedMLDSAWithoutHostTrust(t *testing.T) {
	dir := t.TempDir()
	store, err := credentials.Open(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	legacyPublic, legacyPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := credentials.Identity{AgentID: "node-a", ControlPlaneKeys: []credentials.PinnedKey{
		{Algorithm: int32(signatures.MLDSA65), KeyID: "panel-pq", Value: base64.StdEncoding.EncodeToString(public)},
		{Algorithm: int32(signatures.Ed25519), KeyID: "panel-legacy", Value: base64.StdEncoding.EncodeToString(legacyPublic)},
	}}
	if err := store.Save(id); err != nil {
		t.Fatal(err)
	}
	client := &Client{credentialStore: store}
	task, _ := pluginjob.ByName("http.probe")
	request := &pluginjobv1.LeasePluginJobsRequest{
		AgentId: id.AgentID, StreamChallenge: bytes.Repeat([]byte{2}, 32),
		Availability: pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
		Versioned:    &pluginjobv1.VersionedTaskCapabilities{PolicyTasks: []*pluginjobv1.TaskRef{task.Key().Ref()}},
	}
	lease := &pluginjobv1.PluginLease{
		AgentId: id.AgentID, StreamChallenge: request.StreamChallenge, JobId: uuid.NewString(), LeaseId: uuid.NewString(),
		Grant:             &pluginjobv1.PluginGrant{PluginId: "test-plugin", PackageSha256: strings.Repeat("a", 64), TaskRef: task.Key().Ref()},
		RuntimeGeneration: 1, Deadline: timestamppb.New(time.Now().Add(10 * time.Second)),
	}
	if err := task.DecodeParameters(lease, []byte(`{"steps":[{"id":"index","url":"https://test.example","method":"GET","ipFamily":4}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := validPluginLease(request, lease); err != nil {
		t.Fatal(err)
	}
	marshal := func(message proto.Message) []byte {
		t.Helper()
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	nonce := "plugin-job:" + lease.JobId
	payload := marshal(&securityv1.SignedInstruction{
		AgentId: lease.AgentId, Nonce: nonce, IssuedAt: timestamppb.Now(), ExpiresAt: lease.Deadline,
		InstructionType: string(lease.ProtoReflect().Descriptor().FullName()), Body: marshal(lease),
	})
	signature, err := signatures.Sign(signatures.MLDSA65, private, payload)
	if err != nil {
		t.Fatal(err)
	}
	envelope := &securityv1.SignedEnvelope{Payload: payload, Signatures: []*securityv1.Signature{
		{KeyId: "panel-pq", Algorithm: signatures.MLDSA65, Value: signature},
	}}
	verify := func() error {
		return client.verifyPluginAssignment(nil, envelope, lease, lease.Grant, nonce, lease.Deadline.AsTime())
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	envelope.Signatures[0] = &securityv1.Signature{KeyId: "panel-legacy", Algorithm: signatures.Ed25519, Value: ed25519.Sign(legacyPrivate, payload)}
	if err := verify(); err == nil {
		t.Fatal("accepted Ed25519 for policy-controlled probe")
	}
	lease.Grant.GrantId = "legacy-grant"
	if err := validPluginLease(request, lease); err == nil {
		t.Fatal("accepted a legacy grant for a policy-controlled probe")
	}
}

type pluginJobTestTransport func(*http.Request) (*http.Response, error)

func (f pluginJobTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestPluginStreamPreservesExecutionTimeBeyondIdleLeaseRefresh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	parentDeadline, _ := ctx.Deadline()
	client := &Client{agentID: "node-fixture"}
	called := make(chan time.Time, 1)
	newPluginJobClient(client, &http.Client{Transport: pluginJobTestTransport(func(req *http.Request) (*http.Response, error) {
		deadline, _ := req.Context().Deadline()
		called <- deadline
		return nil, errors.New("fixture transport closed")
	})}, "https://plugin-test.invalid")
	if err := client.pluginJobStream(ctx); err == nil {
		t.Fatal("expected fixture to close the stream")
	}
	select {
	case deadline := <-called:
		if !deadline.Equal(parentDeadline) {
			t.Fatalf("plugin stream shortened the parent deadline from %v to %v", parentDeadline, deadline)
		}
	default:
		t.Fatal("plugin service request did not reach the transport")
	}
}

func TestPluginStreamRetriesWithoutPolicyTasksForOlderPanel(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("plugin leases run on Linux")
	}
	store, err := credentials.Open(filepath.Join(t.TempDir(), "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(credentials.Identity{AgentID: "node-a", ControlPlaneKeys: []credentials.PinnedKey{
		{Algorithm: int32(signatures.MLDSA65), KeyID: "panel", Value: base64.StdEncoding.EncodeToString(public)},
	}}); err != nil {
		t.Fatal(err)
	}
	requests := make(chan *pluginjobv1.LeasePluginJobsRequest, 3)
	handler := connect.NewServerStreamHandler(pluginjobv1connect.PluginJobServiceLeasePluginJobsProcedure,
		func(_ context.Context, request *connect.Request[pluginjobv1.LeasePluginJobsRequest], stream *connect.ServerStream[pluginjobv1.LeasePluginJobsResponse]) error {
			requests <- request.Msg
			if len(request.Msg.GetVersioned().GetPolicyTasks()) != 0 {
				return connect.NewError(connect.CodeInvalidArgument, errors.New("invalid versioned plugin capability report"))
			}
			return stream.Send(&pluginjobv1.LeasePluginJobsResponse{Frame: &pluginjobv1.LeasePluginJobsResponse_Heartbeat{Heartbeat: true}})
		})
	panel := httptest.NewServer(handler)
	defer panel.Close()
	c := &Client{agentID: "node-a", credentialStore: store, cfg: &flags_pkg.Config{EnablePluginProbes: true}}
	newPluginJobClient(c, panel.Client(), panel.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.pluginJobStream(ctx); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 3 {
		t.Fatalf("expected a probe offer, a retry without diagnostics, and a legacy retry, got %d requests", len(requests))
	}
	first, second, third := <-requests, <-requests, <-requests
	if len(first.GetVersioned().GetPolicyTasks()) == 0 ||
		first.GetVersioned().GetProbePolicyState() != pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_ENABLED ||
		len(second.GetVersioned().GetPolicyTasks()) == 0 ||
		second.GetVersioned().GetProbePolicyState() != pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_UNSPECIFIED ||
		len(third.GetVersioned().GetPolicyTasks()) != 0 ||
		bytes.Equal(first.StreamChallenge, second.StreamChallenge) || bytes.Equal(second.StreamChallenge, third.StreamChallenge) {
		t.Fatal("compatibility retries must drop diagnostics before dropping policy tasks and use fresh challenges")
	}
}

func TestPluginLeaseRequiresExactLocalGrantAndTarget(t *testing.T) {
	grant := &pluginjobv1.PluginGrant{PluginId: "cpu-monitor", PackageSha256: strings.Repeat("a", 64),
		GrantId: strings.Repeat("b", 32), Task: pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE}
	request := &pluginjobv1.LeasePluginJobsRequest{AgentId: "node-a", StreamChallenge: bytes.Repeat([]byte{8}, 32), Grants: []*pluginjobv1.PluginGrant{grant}}
	lease := &pluginjobv1.PluginLease{AgentId: request.AgentId, StreamChallenge: request.StreamChallenge,
		JobId: uuid.NewString(), LeaseId: uuid.NewString(), Grant: grant, RuntimeGeneration: 1,
		Deadline:   timestamppb.New(time.Now().Add(3 * time.Second)),
		Parameters: &pluginjobv1.PluginLease_CpuStealSample{CpuStealSample: &pluginjobv1.CpuStealSampleRequest{}},
	}
	if err := validPluginLease(request, lease); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*pluginjobv1.PluginLease){
		"other node":            func(l *pluginjobv1.PluginLease) { l.AgentId = "node-b" },
		"other stream":          func(l *pluginjobv1.PluginLease) { l.StreamChallenge[0]++ },
		"other package":         func(l *pluginjobv1.PluginLease) { l.Grant.PackageSha256 = strings.Repeat("c", 64) },
		"replaced approval":     func(l *pluginjobv1.PluginLease) { l.Grant.GrantId = strings.Repeat("c", 32) },
		"other task":            func(l *pluginjobv1.PluginLease) { l.Grant.Task = 2 },
		"no runtime generation": func(l *pluginjobv1.PluginLease) { l.RuntimeGeneration = 0 },
		"expired":               func(l *pluginjobv1.PluginLease) { l.Deadline = timestamppb.New(time.Now().Add(-time.Second)) },
		"lease too long":        func(l *pluginjobv1.PluginLease) { l.Deadline = timestamppb.New(time.Now().Add(time.Minute)) },
	} {
		t.Run(name, func(t *testing.T) {
			copy := proto.CloneOf(lease)
			mutate(copy)
			if err := validPluginLease(request, copy); err == nil {
				t.Fatal("accepted mismatched lease")
			}
		})
	}
	request.Grants = nil
	if err := validPluginLease(request, lease); err == nil {
		t.Fatal("accepted lease without local approval")
	}
}

func TestPluginLeaseSignaturePurposeAndPersistentReplayProtection(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := &hostops.Trust{AgentID: "node-a", PanelKeys: []credentials.PinnedKey{
		{Algorithm: 1, KeyID: "panel", Value: base64.StdEncoding.EncodeToString(public)},
	}}
	task, _ := pluginjob.ByName("mediaUnlock.probe")
	lease := &pluginjobv1.PluginLease{AgentId: trust.AgentID, JobId: uuid.NewString(), Deadline: timestamppb.New(time.Now().Add(time.Minute)),
		Grant: &pluginjobv1.PluginGrant{TaskRef: task.Key().Ref()}}
	if err := task.DecodeParameters(lease, []byte(`{"groups":[11],"ipMode":4}`)); err != nil {
		t.Fatal(err)
	}
	marshal := func(message proto.Message) []byte {
		t.Helper()
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	nonce := "plugin-job:" + lease.JobId
	payload := marshal(&securityv1.SignedInstruction{
		AgentId: trust.AgentID, Nonce: nonce, IssuedAt: timestamppb.Now(), ExpiresAt: lease.Deadline,
		InstructionType: string(lease.ProtoReflect().Descriptor().FullName()), Body: marshal(lease),
	})
	envelope := &securityv1.SignedEnvelope{Payload: payload, Signatures: []*securityv1.Signature{{
		Algorithm: securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519, KeyId: "panel", Value: ed25519.Sign(private, payload),
	}}}
	deadline := lease.Deadline.AsTime()
	if err := verifyPluginFrame(trust, envelope, lease, nonce, deadline); err != nil {
		t.Fatal(err)
	}
	if err := verifyPluginFrame(trust, envelope, lease, "plugin-cancel:"+lease.JobId, deadline); err == nil {
		t.Fatal("lease signature accepted for cancellation")
	}
	changed := proto.CloneOf(lease)
	changed.RuntimeGeneration++
	if err := verifyPluginFrame(trust, envelope, changed, nonce, deadline); err == nil {
		t.Fatal("lease signature accepted for altered job data")
	}
	changed = proto.CloneOf(lease)
	if err := task.DecodeParameters(changed, []byte(`{"groups":[11],"ipMode":6}`)); err != nil {
		t.Fatal(err)
	}
	if err := verifyPluginFrame(trust, envelope, changed, nonce, deadline); err == nil {
		t.Fatal("lease signature accepted altered versioned parameters")
	}
	path := filepath.Join(t.TempDir(), "nonces.json")
	if err := signing.NewReplayGuard(path).Consume(nonce, deadline); err != nil {
		t.Fatal(err)
	}
	if err := signing.NewReplayGuard(path).Consume(nonce, deadline); err == nil {
		t.Fatal("accepted plugin lease replay after restart")
	}
}

func TestPluginVersionedLeaseRequiresExactTaskGrant(t *testing.T) {
	task, _ := pluginjob.ByName("cpuSteal.sample")
	legacy := pluginprobe.Grant{PluginID: "cpu-monitor", SHA256: strings.Repeat("a", 64), ID: strings.Repeat("b", 32), Task: task.ID}
	grant := legacy.Proto(true)
	request := &pluginjobv1.LeasePluginJobsRequest{
		AgentId: "node-a", StreamChallenge: bytes.Repeat([]byte{8}, 32), Grants: []*pluginjobv1.PluginGrant{legacy.Proto(false)},
		Versioned: &pluginjobv1.VersionedTaskCapabilities{Grants: []*pluginjobv1.PluginGrant{grant}},
	}
	lease := &pluginjobv1.PluginLease{
		AgentId: request.AgentId, StreamChallenge: request.StreamChallenge, JobId: uuid.NewString(),
		LeaseId: uuid.NewString(), Grant: grant, RuntimeGeneration: 1, Deadline: timestamppb.New(time.Now().Add(3 * time.Second)),
	}
	if err := task.DecodeParameters(lease, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := validPluginLease(request, lease); err != nil || !legacy.Matches(lease.Grant) {
		t.Fatalf("legacy local approval did not authorize the same task version: %v", err)
	}
	changed := proto.CloneOf(lease)
	changed.Grant.TaskRef.Version++
	if err := validPluginLease(request, changed); err == nil || legacy.Matches(changed.Grant) {
		t.Fatal("version 1 local approval accepted another task version")
	}
	request.Versioned.Grants = nil
	if err := validPluginLease(request, lease); err == nil {
		t.Fatal("accepted a versioned assignment absent from the stream's grants")
	}
}

func TestRunPluginJobsRetriesTransientNotFound(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("plugin leases run on Linux")
	}
	store, err := credentials.Open(filepath.Join(t.TempDir(), "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(credentials.Identity{AgentID: "node-a", ControlPlaneKeys: []credentials.PinnedKey{
		{Algorithm: int32(signatures.MLDSA65), KeyID: "panel", Value: base64.StdEncoding.EncodeToString(public)},
	}}); err != nil {
		t.Fatal(err)
	}
	var attempts int
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	handler := connect.NewServerStreamHandler(pluginjobv1connect.PluginJobServiceLeasePluginJobsProcedure,
		func(_ context.Context, _ *connect.Request[pluginjobv1.LeasePluginJobsRequest], stream *connect.ServerStream[pluginjobv1.LeasePluginJobsResponse]) error {
			attempts++
			if attempts == 1 {
				return connect.NewError(connect.CodeNotFound, errors.New("panel restarting"))
			}
			cancel()
			return stream.Send(&pluginjobv1.LeasePluginJobsResponse{Frame: &pluginjobv1.LeasePluginJobsResponse_Heartbeat{Heartbeat: true}})
		})
	panel := httptest.NewServer(handler)
	defer panel.Close()
	priorInterval := flags_pkg.GlobalConfig.ReconnectInterval
	flags_pkg.GlobalConfig.ReconnectInterval = 1
	defer func() { flags_pkg.GlobalConfig.ReconnectInterval = priorInterval }()

	c := &Client{agentID: "node-a", credentialStore: store}
	newPluginJobClient(c, panel.Client(), panel.URL)
	c.runPluginJobs(ctx)
	if attempts < 2 {
		t.Fatalf("expected runPluginJobs to retry after transient CodeNotFound, got %d attempt(s)", attempts)
	}
	if isPluginJobsUnsupported(connect.NewError(connect.CodeNotFound, errors.New("404"))) {
		t.Fatal("CodeNotFound must not be treated as permanent plugin job unsupport")
	}
	if !isPluginJobsUnsupported(connect.NewError(connect.CodeUnimplemented, errors.New("501"))) {
		t.Fatal("CodeUnimplemented must be recognized as unsupported")
	}
}

func TestNextPluginJobsUnsupportedBackoff(t *testing.T) {
	got := nextPluginJobsUnsupportedBackoff(0)
	if got != time.Minute {
		t.Fatalf("initial backoff = %v, want 1m", got)
	}
	got = nextPluginJobsUnsupportedBackoff(got)
	if got != 2*time.Minute {
		t.Fatalf("second backoff = %v, want 2m", got)
	}
	got = nextPluginJobsUnsupportedBackoff(got)
	if got != 4*time.Minute {
		t.Fatalf("third backoff = %v, want 4m", got)
	}
	got = nextPluginJobsUnsupportedBackoff(got)
	if got != 5*time.Minute {
		t.Fatalf("capped backoff = %v, want 5m", got)
	}
	if again := nextPluginJobsUnsupportedBackoff(got); again != 5*time.Minute {
		t.Fatalf("steady backoff = %v, want 5m", again)
	}
}

func TestSanitizeDiagnosticDetailAndPlatformDiagnostics(t *testing.T) {
	long := "\x00  bad\nline\twith   中文  and  " + strings.Repeat("a", 200)
	sanitized := pluginprobe.SanitizeDiagnosticText(long)
	if len(sanitized) > 160 {
		t.Fatalf("sanitized detail length = %d, want <= 160", len(sanitized))
	}
	if strings.ContainsAny(sanitized, "\x00\n\r\t") {
		t.Fatalf("sanitized detail kept control characters: %q", sanitized)
	}
	if !strings.HasPrefix(sanitized, "bad line with and ") {
		t.Fatalf("unexpected sanitized prefix: %q", sanitized)
	}
	if runtime.GOOS != "linux" {
		availability, _, sandboxDetail, _, _, _, taskDiags := pluginprobe.AvailabilityWithDiagnostics(t.Context(), nil)
		if availability != pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED || sandboxDetail != "requires-linux" {
			t.Fatalf("non-linux availability=%v detail=%q", availability, sandboxDetail)
		}
		if len(taskDiags) == 0 {
			t.Fatal("expected per-task platform unsupported diagnostics on non-linux")
		}
		for _, diag := range taskDiags {
			if diag.Diagnostic != pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_PLATFORM_UNSUPPORTED || diag.Detail != "requires-linux" {
				t.Fatalf("unexpected task diagnostic on non-linux: %#v", diag)
			}
		}
	}
}

func TestCurrentHostManifestDoesNotReturnStaleManifestWithPath(t *testing.T) {
	stale := &hostops.Manifest{
		ManifestPath: filepath.Join(t.TempDir(), "missing-manifest.json"),
		ServiceName:  "stale-service",
	}
	withConfigPath := &Client{
		cfg:          &flags_pkg.Config{ServiceManifestFile: stale.ManifestPath},
		hostManifest: stale,
	}
	if got := withConfigPath.currentHostManifest(); got != nil {
		t.Fatalf("expected nil when configured manifest cannot be read, got %#v", got)
	}
	withManifestPathOnly := &Client{
		hostManifest: stale,
	}
	if got := withManifestPathOnly.currentHostManifest(); got != nil {
		t.Fatalf("expected nil when manifest path cannot be read, got %#v", got)
	}
	inMemoryOnly := &Client{
		hostManifest: &hostops.Manifest{ServiceName: "in-memory-stub"},
	}
	if got := inMemoryOnly.currentHostManifest(); got != inMemoryOnly.hostManifest {
		t.Fatalf("expected in-memory manifest stub fallback without path, got %#v", got)
	}
}

func TestPolicyPluginTasksAdvertisesTier0AndOptOutTier1(t *testing.T) {
	c := &Client{}
	offlineOnly := c.policyPluginTasks(pluginProbeSettings{Enabled: false}, false, pluginprobe.CapabilityFlags{
		SupportsSandboxExec: true,
		SandboxEgressDenied: true,
	})
	if !slicesContainsTask(offlineOnly, "sandbox.exec") {
		t.Fatalf("expected sandbox.exec advertised without EnablePluginProbes, got %v", offlineOnly)
	}
	if slicesContainsTask(offlineOnly, "sandbox.execNet") {
		t.Fatalf("sandbox.execNet must not be advertised when node egress is denied, got %v", offlineOnly)
	}
	if slicesContainsTask(offlineOnly, "http.probe") || slicesContainsTask(offlineOnly, "tcp.probe") {
		t.Fatalf("http/tcp probes must stay gated by EnablePluginProbes, got %v", offlineOnly)
	}

	egressEnabled := c.policyPluginTasks(pluginProbeSettings{Enabled: false}, false, pluginprobe.CapabilityFlags{
		SupportsSandboxExec: true,
		SandboxEgressDenied: false,
	})
	if !slicesContainsTask(egressEnabled, "sandbox.exec") || !slicesContainsTask(egressEnabled, "sandbox.execNet") {
		t.Fatalf("expected sandbox.exec and sandbox.execNet advertised by default when sandbox is ready, got %v", egressEnabled)
	}
}

func TestExecutePolicyPluginJobDeniesSandboxNetWhenManifestUnreadable(t *testing.T) {
	task, ok := pluginjob.ByName("sandbox.execNet")
	if !ok {
		t.Fatal("sandbox.execNet task missing")
	}
	lease := &pluginjobv1.PluginLease{
		AgentId: "node-a",
		JobId:   uuid.NewString(),
		LeaseId: uuid.NewString(),
		Grant: &pluginjobv1.PluginGrant{
			PluginId:      "generic-v1",
			PackageSha256: strings.Repeat("a", 64),
			TaskRef:       task.Key().Ref(),
		},
	}
	if err := task.DecodeParameters(lease, []byte(`{"command":"curl https://example.com","networkMode":"SANDBOX_NETWORK_MODE_EGRESS"}`)); err != nil {
		t.Fatal(err)
	}
	c := &Client{cfg: &flags_pkg.Config{ServiceManifestFile: filepath.Join(t.TempDir(), "missing-manifest.json")}}
	report := c.executePolicyPluginJob(t.Context(), lease, task)
	if report.Outcome != pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED ||
		report.Error != pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED {
		t.Fatalf("expected local approval denial for sandbox.execNet with missing configured manifest, got %v / %v", report.Outcome, report.Error)
	}
}

func TestRunPluginJobsCleanRefreshReconnectsWithoutBackoff(t *testing.T) {
	previousMin := pluginJobCleanRefreshMinDuration
	previousInterval := flags_pkg.GlobalConfig.ReconnectInterval
	pluginJobCleanRefreshMinDuration = 20 * time.Millisecond
	flags_pkg.GlobalConfig.ReconnectInterval = 5
	t.Cleanup(func() {
		pluginJobCleanRefreshMinDuration = previousMin
		flags_pkg.GlobalConfig.ReconnectInterval = previousInterval
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var attempts int
	var timestamps []time.Time
	runPluginJobLoop(ctx, func(context.Context) error {
		attempts++
		timestamps = append(timestamps, time.Now())
		switch attempts {
		case 1:
			time.Sleep(30 * time.Millisecond)
			return nil
		case 2:
			cancel()
			return nil
		default:
			return context.Canceled
		}
	})
	if attempts != 2 {
		t.Fatalf("expected 2 stream attempts, got %d", attempts)
	}
	gap := timestamps[1].Sub(timestamps[0]) - 30*time.Millisecond
	if gap > 500*time.Millisecond {
		t.Fatalf("expected immediate reconnect after clean refresh, waited %v", gap)
	}

	// Abnormally short clean closes still apply retry.Wait backoff to avoid tight spin loops.
	shortCtx, shortCancel := context.WithCancel(t.Context())
	defer shortCancel()
	flags_pkg.GlobalConfig.ReconnectInterval = 1
	shortAttempts := 0
	var shortTimestamps []time.Time
	runPluginJobLoop(shortCtx, func(context.Context) error {
		shortAttempts++
		shortTimestamps = append(shortTimestamps, time.Now())
		if shortAttempts == 1 {
			return nil
		}
		shortCancel()
		return nil
	})
	if shortAttempts != 2 {
		t.Fatalf("expected 2 short-close attempts, got %d", shortAttempts)
	}
	if shortGap := shortTimestamps[1].Sub(shortTimestamps[0]); shortGap < 700*time.Millisecond {
		t.Fatalf("expected short clean close to obey backoff wait, waited only %v", shortGap)
	}
}

func slicesContainsTask(tasks []pluginjob.TaskKey, name string) bool {
	for _, task := range tasks {
		if task.Name == name {
			return true
		}
	}
	return false
}
