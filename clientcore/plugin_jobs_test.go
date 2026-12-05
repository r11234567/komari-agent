package clientcore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	"github.com/komari-monitor/komari-agent/core/signing"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/pluginjob"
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
