package clientcore

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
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
)

const pluginLeaseClockSkew = 5 * time.Second
const (
	pluginJobsUnsupportedMinBackoff = time.Minute
	pluginJobsUnsupportedMaxBackoff = 5 * time.Minute
)

var errPluginCapabilitiesChanged = errors.New("local plugin capabilities changed")

type pluginStreamRefresh struct {
	mu      sync.Mutex
	active  bool
	pending bool
	cancel  context.CancelCauseFunc
}

func (r *pluginStreamRefresh) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending {
		return false
	}
	r.active = true
	return true
}

func (r *pluginStreamRefresh) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = false
	if r.pending {
		r.cancel(errPluginCapabilitiesChanged)
	}
}

func (r *pluginStreamRefresh) changed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = true
	if !r.active {
		r.cancel(errPluginCapabilitiesChanged)
	}
}

func isPluginJobsUnsupported(err error) bool {
	var connectErr *connect.Error
	return errors.As(err, &connectErr) && connectErr.Code() == connect.CodeUnimplemented
}

func nextPluginJobsUnsupportedBackoff(current time.Duration) time.Duration {
	if current < pluginJobsUnsupportedMinBackoff {
		return pluginJobsUnsupportedMinBackoff
	}
	next := current * 2
	if next > pluginJobsUnsupportedMaxBackoff {
		return pluginJobsUnsupportedMaxBackoff
	}
	return next
}

func waitPluginJobsUnsupported(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		delay = pluginJobsUnsupportedMinBackoff
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *Client) currentHostManifest() *hostops.Manifest {
	var manifestPath string
	if c.cfg != nil && c.cfg.ServiceManifestFile != "" {
		manifestPath = c.cfg.ServiceManifestFile
	} else if c.hostManifest != nil && c.hostManifest.ManifestPath != "" {
		manifestPath = c.hostManifest.ManifestPath
	}
	if manifestPath != "" {
		m, err := hostops.ReadManifest(manifestPath)
		if err != nil {
			return nil
		}
		if _, err := hostops.ReadPolicy(m); err != nil {
			return nil
		}
		return m
	}
	return c.hostManifest
}

var pluginJobCleanRefreshMinDuration = 5 * time.Second

func (c *Client) runPluginJobs(ctx context.Context) {
	if runtime.GOOS != "linux" {
		return
	}
	if _, ok := c.identity(); !ok || c.pluginJobs == nil {
		return
	}
	runPluginJobLoop(ctx, c.pluginJobStream)
}

func runPluginJobLoop(ctx context.Context, runStream func(context.Context) error) {
	var retry retryPolicy
	var unsupportedBackoff time.Duration
	for ctx.Err() == nil {
		started := time.Now()
		err := runStream(ctx)
		if errors.Is(err, errPluginCapabilitiesChanged) {
			retry.Reset()
			unsupportedBackoff = 0
			continue
		}
		if err == nil && time.Since(started) >= pluginJobCleanRefreshMinDuration {
			retry.Reset()
			unsupportedBackoff = 0
			continue
		}
		var reportErr *pluginJobReportError
		if !errors.As(err, &reportErr) && isPluginJobsUnsupported(err) {
			unsupportedBackoff = nextPluginJobsUnsupportedBackoff(unsupportedBackoff)
			if !waitPluginJobsUnsupported(ctx, unsupportedBackoff) {
				return
			}
			continue
		}
		unsupportedBackoff = 0
		if !retry.Wait(ctx, err) {
			return
		}
	}
}

type pluginJobReportError struct{ cause error }

func (e *pluginJobReportError) Error() string {
	return fmt.Sprintf("report plugin job: %v", e.cause)
}

func (e *pluginJobReportError) Unwrap() error { return e.cause }

func (c *Client) pluginJobStream(parent context.Context) error {
	err := c.pluginJobStreamWithProbes(parent, true, true)
	if rejectsPluginCapabilities(err) {
		err = c.pluginJobStreamWithProbes(parent, true, false)
	}
	if rejectsPluginCapabilities(err) {
		return c.pluginJobStreamWithProbes(parent, false, false)
	}
	return err
}

func rejectsPluginCapabilities(err error) bool {
	var rpcErr *connect.Error
	return errors.As(err, &rpcErr) && rpcErr.Code() == connect.CodeInvalidArgument &&
		rpcErr.Message() == "invalid versioned plugin capability report"
}

func (c *Client) pluginJobStreamWithProbes(parent context.Context, advertiseProbes, advertiseDiagnostics bool) (result error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	refresh := &pluginStreamRefresh{cancel: cancel}
	manifest := c.currentHostManifest()
	var watchManifestPath string
	if manifest == nil {
		if c.cfg != nil && c.cfg.ServiceManifestFile != "" {
			watchManifestPath = c.cfg.ServiceManifestFile
		} else if c.hostManifest != nil {
			watchManifestPath = c.hostManifest.ManifestPath
		}
	}
	if changes := watchPluginCapabilities(ctx, manifest, watchManifestPath); changes != nil {
		go func() {
			select {
			case _, ok := <-changes:
				if ok {
					refresh.changed()
				}
			case <-ctx.Done():
			}
		}()
	}
	var probeChanges <-chan struct{}
	if c.cfg != nil && c.cfg.ConfigFile != "" && advertiseProbes {
		probeChanges, _ = credentials.WatchChanges(ctx, c.cfg.ConfigFile)
	}
	settings := c.pluginProbeSettings()
	exports := advertisedProbeExports(settings)
	if c.cfg != nil && c.cfg.ConfigFile != "" && advertiseProbes {
		go func() {
			const fallbackInterval = 500 * time.Millisecond
			interval := fallbackInterval
			if probeChanges != nil {
				// Config writes are handled immediately by inotify. This also
				// rechecks export directories whose changes aren't watched.
				interval = 20 * time.Second
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case _, ok := <-probeChanges:
					if !ok {
						probeChanges = nil
						ticker.Reset(fallbackInterval)
					}
				case <-ticker.C:
				case <-ctx.Done():
					return
				}
				current := c.pluginProbeSettings()
				if current.Enabled != settings.Enabled || !maps.Equal(current.Exports, settings.Exports) ||
					!slices.Equal(exports, advertisedProbeExports(current)) {
					refresh.changed()
					return
				}
			}
		}()
	}
	defer func() {
		if errors.Is(context.Cause(ctx), errPluginCapabilitiesChanged) {
			result = errPluginCapabilitiesChanged
		}
	}()
	snap := pluginprobe.ProbeCapabilities(ctx, manifest)
	if snap.Trust != nil && (snap.Trust.AgentID != c.agentIDValue() || snap.Trust.Endpoint != c.endpoint) {
		return errors.New("plugin stream identity differs from protected host trust")
	}

	challenge := make([]byte, 32)
	rand.Read(challenge)
	request := connect.NewRequest(&pluginjobv1.LeasePluginJobsRequest{
		AgentId: c.agentIDValue(), Availability: snap.Availability, StreamChallenge: challenge,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{},
	})
	if advertiseDiagnostics {
		request.Msg.Versioned.SandboxDiagnostic = snap.SandboxDiagnostic
		request.Msg.Versioned.SandboxDiagnosticDetail = snap.SandboxDetail
		request.Msg.Versioned.TaskDiagnostics = snap.TaskDiagnostics
		request.Msg.Versioned.SupportsPreparePlugin = snap.SupportsPreparePlugin
		request.Msg.Versioned.SandboxEgressApproved = snap.Flags.SandboxEgressApproved
		request.Msg.Versioned.SandboxEgressDenied = snap.Flags.SandboxEgressDenied
		request.Msg.Versioned.SupportsSandboxExec = snap.Flags.SupportsSandboxExec
		request.Msg.Versioned.SupportsHostExec = snap.Flags.SupportsHostExec
	}
	for _, key := range snap.Supported {
		task, known := pluginjob.ByKey(key)
		if !known {
			return errors.New("installed plugin probe has no registered wire schema")
		}
		request.Msg.Versioned.SupportedTasks = append(request.Msg.Versioned.SupportedTasks, key.Ref())
		if task.ID != pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED {
			request.Msg.SupportedTasks = append(request.Msg.SupportedTasks, task.ID)
		}
	}
	for _, grant := range snap.Grants {
		if legacy := grant.Proto(false); legacy != nil {
			request.Msg.Grants = append(request.Msg.Grants, legacy)
		}
		if advertiseDiagnostics || snap.Availability == pluginjobv1.Availability_AVAILABILITY_READY {
			request.Msg.Versioned.Grants = append(request.Msg.Versioned.Grants, grant.Proto(true))
		}
	}
	if advertiseProbes {
		_, hasPanelKey := c.pluginProbeIdentity()
		diagnostic := pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_ENABLED
		if !hasPanelKey {
			diagnostic = pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_PANEL_KEY_REQUIRED
		} else {
			keys := c.policyPluginTasks(settings, len(exports) != 0, snap.Flags)
			if settings.Enabled {
				request.Msg.Versioned.ExportNames = exports
			}
			for _, key := range keys {
				request.Msg.Versioned.PolicyTasks = append(request.Msg.Versioned.PolicyTasks, key.Ref())
			}
			if len(keys) == 0 && !settings.Enabled {
				diagnostic = pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_DISABLED
			}
		}
		if advertiseDiagnostics {
			request.Msg.Versioned.ProbePolicyState = diagnostic
		}
	}
	c.authorize(request.Header())
	request.Header().Set("Komari-Plugin-Lease-Mode", "sequential-v1")
	streamCtx, touch, stopWatchdog := streamWatchdog(ctx, streamIdleTimeout)
	defer stopWatchdog()
	stream, err := c.pluginJobs.LeasePluginJobs(streamCtx, request)
	if err != nil {
		if streamCtx.Err() != nil && ctx.Err() == nil {
			return errStreamIdleTimeout
		}
		return err
	}
	defer stream.Close()
	err = c.receivePluginJobsWithTouch(streamCtx, func() { cancel(nil) }, stream, request.Msg, snap.Trust, refresh, touch)
	if streamCtx.Err() != nil && ctx.Err() == nil {
		return errStreamIdleTimeout
	}
	return err
}

type pluginJobReceiver interface {
	Receive() bool
	Msg() *pluginjobv1.LeasePluginJobsResponse
	Err() error
}

func (c *Client) receivePluginJobs(ctx context.Context, cancelStream context.CancelFunc, stream pluginJobReceiver, request *pluginjobv1.LeasePluginJobsRequest, trust *hostops.Trust, refresh *pluginStreamRefresh) error {
	return c.receivePluginJobsWithTouch(ctx, cancelStream, stream, request, trust, refresh, nil)
}

func (c *Client) receivePluginJobsWithTouch(ctx context.Context, cancelStream context.CancelFunc, stream pluginJobReceiver, request *pluginjobv1.LeasePluginJobsRequest, trust *hostops.Trust, refresh *pluginStreamRefresh, touch func()) (result error) {
	var active *pluginjobv1.PluginLease
	var stop context.CancelFunc
	var reporting <-chan struct{}
	var done <-chan struct{}
	reportFailure := make(chan error, 1)
	defer func() {
		if stop != nil {
			stop()
			<-done
		}
		select {
		case err := <-reportFailure:
			result = err
		default:
		}
	}()
	for stream.Receive() {
		if touch != nil {
			touch()
		}
		select {
		case <-done:
			active, stop, reporting, done = nil, nil, nil, nil
		default:
		}
		frame := stream.Msg()
		if frame.GetHeartbeat() {
			continue
		}
		if wire := frame.GetCancellation(); wire != nil {
			cancellation := wire.GetCancellation()
			if active == nil || cancellation == nil || !proto.Equal(active, cancellation.Lease) {
				continue
			}
			deadline := active.Deadline.AsTime()
			nonce := "plugin-cancel:" + active.LeaseId
			if err := c.verifyPluginAssignment(trust, wire.GetEnvelope(), cancellation, active.GetGrant(), nonce, deadline); err != nil {
				return err
			}
			if c.replayGuard == nil {
				return errors.New("plugin replay protection is unavailable")
			}
			if err := c.replayGuard.Consume(nonce, deadline); err != nil {
				return err
			}
			stop()
			continue
		}
		wire := frame.GetLease()
		lease := wire.GetLease()
		if lease == nil {
			return errors.New("unexpected plugin lease frame")
		}
		if active != nil {
			select {
			case <-reporting:
				// The panel may receive the old result and issue this lease
				// before the Agent receives the report acknowledgement.
				select {
				case <-done:
				case <-ctx.Done():
					return ctx.Err()
				}
			default:
				return errors.New("unexpected plugin lease frame")
			}
		}
		if err := validPluginLease(request, lease); err != nil {
			return err
		}
		if err := c.verifyPluginAssignment(trust, wire.GetEnvelope(), lease, lease.GetGrant(), "plugin-job:"+lease.JobId, lease.Deadline.AsTime()); err != nil {
			return err
		}
		if c.replayGuard == nil {
			return errors.New("plugin replay protection is unavailable")
		}
		if !refresh.begin() {
			return errPluginCapabilitiesChanged
		}
		if err := c.replayGuard.Consume("plugin-job:"+lease.JobId, lease.Deadline.AsTime()); err != nil {
			refresh.end()
			return err
		}
		runCtx, runStop := context.WithDeadline(ctx, lease.Deadline.AsTime())
		executionStopped := make(chan struct{})
		finished := make(chan struct{})
		active, stop, reporting, done = lease, runStop, executionStopped, finished
		go func() {
			defer close(finished)
			defer refresh.end()
			var report *pluginjobv1.ReportPluginJobRequest
			if task, _ := pluginjob.ByGrant(lease.GetGrant()); task.PolicyTask {
				report = c.executePolicyPluginJob(runCtx, lease, task)
			} else {
				report = c.executePluginJob(runCtx, trust, lease)
			}
			runStop()
			close(executionStopped)
			report.AgentId, report.StreamChallenge = request.AgentId, request.StreamChallenge
			report.JobId, report.LeaseId = lease.JobId, lease.LeaseId
			if lease.Grant.TaskRef == nil {
				report.Error = pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED
			}
			if err := c.reportPluginJob(ctx, report); err != nil && ctx.Err() == nil {
				reportFailure <- &pluginJobReportError{cause: err}
				cancelStream()
			}
		}()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil
	}
	return stream.Err()
}

func validPluginLease(request *pluginjobv1.LeasePluginJobsRequest, lease *pluginjobv1.PluginLease) error {
	remaining := time.Until(lease.GetDeadline().AsTime())
	task, known := pluginjob.ByGrant(lease.GetGrant())
	if !known || lease.GetDeadline() == nil || lease.Deadline.CheckValid() != nil ||
		remaining <= 0 || remaining > task.Timeout+pluginLeaseClockSkew ||
		lease.AgentId != request.AgentId || !bytes.Equal(lease.StreamChallenge, request.StreamChallenge) ||
		len(lease.JobId) != 36 || len(lease.LeaseId) != 36 || lease.RuntimeGeneration == 0 ||
		!task.HasParameters(lease) ||
		len(lease.ProtoReflect().GetUnknown()) != 0 {
		return errors.New("invalid plugin lease binding, duration or task")
	}
	if task.PolicyTask {
		if lease.GetGrant().GetGrantId() != "" || !slices.ContainsFunc(request.GetVersioned().GetPolicyTasks(), func(ref *pluginjobv1.TaskRef) bool {
			key, valid := pluginjob.KeyFromRef(ref)
			return valid && key == task.Key()
		}) {
			return errors.New("plugin lease does not match an advertised probe capability")
		}
		return nil
	}
	grants := request.Grants
	if lease.Grant.TaskRef != nil {
		grants = request.GetVersioned().GetGrants()
	}
	for _, grant := range grants {
		if proto.Equal(grant, lease.Grant) {
			return nil
		}
	}
	return errors.New("plugin lease does not match an advertised local approval")
}

func verifyPluginFrame(trust *hostops.Trust, envelope *securityv1.SignedEnvelope, expected proto.Message, nonce string, deadline time.Time) error {
	if trust == nil {
		return errors.New("plugin assignment received while sandbox is unavailable")
	}
	return verifyPluginFrameIdentity(trust.Identity(), envelope, expected, nonce, deadline)
}

func (c *Client) pluginProbeIdentity() (credentials.Identity, bool) {
	identity, ok := c.identity()
	if !ok {
		return credentials.Identity{}, false
	}
	identity.ControlPlaneKeys = slices.DeleteFunc(slices.Clone(identity.ControlPlaneKeys), func(key credentials.PinnedKey) bool {
		return key.Algorithm != int32(signatures.MLDSA65)
	})
	identity.PolicyAlgorithms = []int32{int32(signatures.MLDSA65)}
	return identity, len(identity.ControlPlaneKeys) > 0
}

func (c *Client) verifyPluginAssignment(trust *hostops.Trust, envelope *securityv1.SignedEnvelope, expected proto.Message, grant *pluginjobv1.PluginGrant, nonce string, deadline time.Time) error {
	if task, _ := pluginjob.ByGrant(grant); task.PolicyTask {
		identity, ok := c.pluginProbeIdentity()
		if !ok {
			return errors.New("a pinned panel ML-DSA-65 key is required for probes")
		}
		return verifyPluginFrameIdentity(identity, envelope, expected, nonce, deadline)
	}
	return verifyPluginFrame(trust, envelope, expected, nonce, deadline)
}

func verifyPluginFrameIdentity(identity credentials.Identity, envelope *securityv1.SignedEnvelope, expected proto.Message, nonce string, deadline time.Time) error {
	instruction, err := signing.New(identity, nil).Verify(envelope)
	if err != nil {
		return err
	}
	if instruction.InstructionType != string(expected.ProtoReflect().Descriptor().FullName()) ||
		instruction.Nonce != nonce || !deadline.Equal(instruction.ExpiresAt) ||
		!instruction.ExpiresAt.After(instruction.IssuedAt) || !time.Now().Before(deadline) {
		return errors.New("invalid signed plugin purpose or deadline")
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(expected)
	if err != nil {
		return err
	}
	if !bytes.Equal(body, instruction.Body) {
		return errors.New("plugin frame does not match its signed body")
	}
	return nil
}

func (c *Client) reportPluginJob(ctx context.Context, report *pluginjobv1.ReportPluginJobRequest) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var err error
	for attempt := range 2 {
		req := connect.NewRequest(report)
		c.authorize(req.Header())
		_, err = c.pluginJobs.ReportPluginJob(ctx, req)
		if err == nil || connect.CodeOf(err) != connect.CodeUnavailable || attempt == 1 {
			return err
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

func newPluginJobClient(c *Client, httpClient connect.HTTPClient, baseURL string) {
	c.pluginJobs = pluginjobv1connect.NewPluginJobServiceClient(httpClient, baseURL, connect.WithReadMaxBytes(320<<10), connect.WithSendMaxBytes(576<<10))
}
