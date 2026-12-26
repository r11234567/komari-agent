package files

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/komari-monitor/komari-agent/core/osidentity"
	filev1 "github.com/r11234567/komari-proto/gen/go/komari/file/v1"
)

const WorkerArgument = "--workspace-file-worker"

const maxWorkerQueuedRequests = 16

var workerCancelGracePeriod = 10 * time.Second

type workerRequest struct {
	ID        string
	Seq       uint64 `json:"seq,omitempty"`
	Scope     string
	Operation filev1.FileOperation
	Args      map[string]any
	Cancel    bool `json:"cancel,omitempty"`
}
type workerResponse struct {
	ID        string
	Seq       uint64 `json:"seq,omitempty"`
	Cancelled bool   `json:"cancelled,omitempty"`
	Event     *filev1.AgentFileEvent
}

type activeKey struct {
	id  string
	seq uint64
}

type activeEntry struct {
	cancel context.CancelFunc
}

var executeWorkerOp = ExecuteWithScopeContext

// ServeWorker runs only after exec has applied the target credentials. Keeping
// one worker per grant preserves upload state without sharing it across users.
func ServeWorker(input io.Reader, output io.Writer) error {
	decoder, encoder := json.NewDecoder(input), json.NewEncoder(output)
	decoder.UseNumber()
	var outputMu sync.Mutex
	var activeMu sync.Mutex
	active := make(map[activeKey]*activeEntry)
	cancelAll := func() {
		activeMu.Lock()
		for _, entry := range active {
			entry.cancel()
		}
		activeMu.Unlock()
	}
	var tasks sync.WaitGroup
	slots := make(chan struct{}, 4)
	for {
		var request workerRequest
		if err := decoder.Decode(&request); err != nil {
			if errors.Is(err, io.EOF) {
				tasks.Wait()
				return nil
			}
			cancelAll()
			tasks.Wait()
			return err
		}
		key := activeKey{id: request.ID, seq: request.Seq}
		if request.Cancel {
			activeMu.Lock()
			entry := active[key]
			activeMu.Unlock()
			if entry != nil {
				entry.cancel()
			} else {
				outputMu.Lock()
				_ = encoder.Encode(workerResponse{ID: request.ID, Seq: request.Seq, Cancelled: true})
				outputMu.Unlock()
			}
			continue
		}
		activeMu.Lock()
		if len(active) >= maxWorkerQueuedRequests {
			activeMu.Unlock()
			outputMu.Lock()
			_ = encoder.Encode(workerResponse{
				ID:  request.ID,
				Seq: request.Seq,
				Event: &filev1.AgentFileEvent{
					RequestId: request.ID,
					Operation: request.Operation,
					Error:     "file worker queue is full",
				},
			})
			outputMu.Unlock()
			continue
		}
		reqCtx, reqCancel := context.WithCancel(context.Background())
		entry := &activeEntry{cancel: reqCancel}
		active[key] = entry
		activeMu.Unlock()
		tasks.Add(1)
		go func(request workerRequest, key activeKey, entry *activeEntry, reqCtx context.Context, reqCancel context.CancelFunc) {
			defer func() {
				activeMu.Lock()
				if active[key] == entry {
					delete(active, key)
				}
				activeMu.Unlock()
				reqCancel()
				tasks.Done()
			}()
			sendCancelled := func() {
				outputMu.Lock()
				_ = encoder.Encode(workerResponse{ID: request.ID, Seq: request.Seq, Cancelled: true})
				outputMu.Unlock()
			}
			select {
			case slots <- struct{}{}:
			case <-reqCtx.Done():
				sendCancelled()
				return
			}
			event := func() *filev1.AgentFileEvent {
				defer func() { <-slots }()
				return executeWorkerOp(reqCtx, request.Scope, request.Operation, request.Args)
			}()
			if reqCtx.Err() != nil {
				sendCancelled()
				return
			}
			outputMu.Lock()
			defer outputMu.Unlock()
			_ = encoder.Encode(workerResponse{ID: request.ID, Seq: request.Seq, Event: event})
		}(request, key, entry, reqCtx, reqCancel)
	}
}

type Executor struct {
	ctx     context.Context
	mu      sync.Mutex
	closed  bool
	workers map[string]*fileWorker
	options ExecutorOptions
}

type ExecutorOptions struct {
	// Evaluated in the parent for each transfer, after token refreshes. The
	// callback and its credentials are never sent to account workers.
	AuthorizeTransfer func(http.Header)
	// Wraps the upstream transport in the parent, so the account worker never
	// receives the Agent signing key.
	WrapTransferClient func(*http.Client) *http.Client
	// Evaluated when starting a worker to align root workspace file access with
	// remote root execution policy instead of diverging from WebSSH.
	RootAllowed func() bool
}
type fileWorker struct {
	username   string
	cmd        *exec.Cmd
	input      io.WriteCloser
	encoder    *json.Encoder
	writeMu    sync.Mutex
	mu         sync.Mutex
	nextSeq    atomic.Uint64
	pending    map[uint64]chan *filev1.AgentFileEvent
	pendingIDs map[string]struct{}
	cancelling map[uint64]chan struct{}
	lastUsed   time.Time
	closed     bool
	done       chan struct{}
}

func NewExecutor(ctx context.Context, options ...ExecutorOptions) *Executor {
	e := &Executor{ctx: ctx, workers: make(map[string]*fileWorker)}
	if len(options) > 0 {
		e.options = options[0]
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				e.Close()
				return
			case <-ticker.C:
				e.mu.Lock()
				for scope, w := range e.workers {
					w.mu.Lock()
					idle := len(w.pending) == 0 && time.Since(w.lastUsed) >= 3*time.Minute
					closed := w.closed
					w.mu.Unlock()
					if idle || closed {
						w.stop()
						delete(e.workers, scope)
					}
				}
				e.mu.Unlock()
			}
		}
	}()
	return e
}

func (e *Executor) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	for key, w := range e.workers {
		w.stop()
		delete(e.workers, key)
	}
}

// ExecuteAssignment validates a strongly-typed FileAssignment and runs it inside
// the workspace OS-account worker using the validated wire operation.
func (e *Executor) ExecuteAssignment(ctx context.Context, assignment *filev1.FileAssignment) *filev1.AgentFileEvent {
	if assignment == nil {
		return &filev1.AgentFileEvent{Error: "file assignment is required"}
	}
	operation, args, err := decodeAssignment(assignment)
	if err != nil {
		return &filev1.AgentFileEvent{
			RequestId: assignment.GetRequestId(),
			Operation: assignment.GetOperation(),
			Error:     err.Error(),
		}
	}
	event := e.Execute(ctx, assignment.GetWorkspaceId(), assignment.GetSystemUser(), assignment.GetRequestId(), operation, args)
	event.RequestId = assignment.GetRequestId()
	return event
}

func (e *Executor) Execute(ctx context.Context, scope, username, requestID string, operation filev1.FileOperation, args map[string]any) *filev1.AgentFileEvent {
	failure := func(err error) *filev1.AgentFileEvent {
		return &filev1.AgentFileEvent{Operation: operation, Error: err.Error()}
	}
	if err := ctx.Err(); err != nil {
		return failure(err)
	}
	if scope == "" || requestID == "" {
		return failure(errors.New("a scoped workspace assignment is required"))
	}
	// Never accept a relay override from remote metadata, and never mutate a
	// caller's map while sibling operations may still be using it.
	workerArgs := make(map[string]any, len(args)+1)
	for key, value := range args {
		if key != workerTransferURL {
			workerArgs[key] = value
		}
	}
	if operation == filev1.FileOperation_FILE_OPERATION_UPLOAD_STREAM || operation == filev1.FileOperation_FILE_OPERATION_DOWNLOAD_STREAM {
		endpoint, closeRelay, err := newWorkerTransferRelay(ctx, workerArgs, e.options)
		if err != nil {
			return failure(err)
		}
		defer closeRelay()
		workerArgs[workerTransferURL] = endpoint
		delete(workerArgs, "transfer_token")
	}
	e.mu.Lock()
	w := e.workers[scope]
	if w != nil {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			delete(e.workers, scope)
			w = nil
		}
	}
	rootAllowed := false
	if w == nil && e.options.RootAllowed != nil {
		rootAllowed = e.options.RootAllowed()
	}
	e.mu.Unlock()
	if w == nil {
		candidate, err := startFileWorker(e.ctx, username, rootAllowed)
		if err != nil {
			return failure(err)
		}
		e.mu.Lock()
		if e.closed || e.ctx.Err() != nil {
			e.mu.Unlock()
			candidate.stop()
			return failure(errors.New("file worker executor is closed"))
		}
		if existing := e.workers[scope]; existing != nil {
			existing.mu.Lock()
			closed := existing.closed
			existing.mu.Unlock()
			if !closed {
				e.mu.Unlock()
				candidate.stop()
				w = existing
			} else {
				e.workers[scope] = candidate
				e.mu.Unlock()
				w = candidate
			}
		} else {
			e.workers[scope] = candidate
			e.mu.Unlock()
			w = candidate
		}
	}
	if w.username != username {
		return failure(errors.New("workspace OS account cannot change"))
	}
	response := make(chan *filev1.AgentFileEvent, 1)
	seq := w.nextSeq.Add(1)
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return failure(errors.New("file worker is closed"))
	}
	if w.pending == nil {
		w.pending = make(map[uint64]chan *filev1.AgentFileEvent)
	}
	if w.pendingIDs == nil {
		w.pendingIDs = make(map[string]struct{})
	}
	if w.cancelling == nil {
		w.cancelling = make(map[uint64]chan struct{})
	}
	if _, exists := w.pendingIDs[requestID]; exists {
		w.mu.Unlock()
		return failure(errors.New("duplicate worker request"))
	}
	w.pending[seq] = response
	w.pendingIDs[requestID] = struct{}{}
	w.lastUsed = time.Now()
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		delete(w.pending, seq)
		delete(w.pendingIDs, requestID)
		w.lastUsed = time.Now()
		w.mu.Unlock()
	}()
	w.writeMu.Lock()
	err := w.encoder.Encode(workerRequest{ID: requestID, Seq: seq, Scope: scope, Operation: operation, Args: workerArgs})
	w.writeMu.Unlock()
	if err != nil {
		w.stop()
		return failure(fmt.Errorf("send file worker request: %w", err))
	}
	select {
	case event := <-response:
		return event
	case <-ctx.Done():
		if e.ctx.Err() != nil {
			w.stop()
		} else {
			ackCh := make(chan struct{})
			w.mu.Lock()
			if w.cancelling == nil {
				w.cancelling = make(map[uint64]chan struct{})
			}
			w.cancelling[seq] = ackCh
			w.mu.Unlock()
			w.writeMu.Lock()
			cancelErr := w.encoder.Encode(workerRequest{ID: requestID, Seq: seq, Cancel: true})
			w.writeMu.Unlock()
			if cancelErr != nil {
				w.mu.Lock()
				delete(w.cancelling, seq)
				w.mu.Unlock()
				w.stop()
			} else {
				grace := workerCancelGracePeriod
				go func(seq uint64, ackCh chan struct{}, grace time.Duration) {
					timer := time.NewTimer(grace)
					defer timer.Stop()
					select {
					case <-ackCh:
					case <-w.done:
					case <-timer.C:
						w.mu.Lock()
						delete(w.cancelling, seq)
						w.mu.Unlock()
						w.stop()
					}
				}(seq, ackCh, grace)
			}
		}
		return failure(ctx.Err())
	case <-w.done:
		return failure(errors.New("OS account file worker exited or was cancelled"))
	}
}

func startFileWorker(ctx context.Context, username string, rootAllowed bool) (*fileWorker, error) {
	identity, err := osidentity.ResolveRemote(username, rootAllowed)
	if err != nil {
		return nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, executable, WorkerArgument)
	if err := identity.Configure(cmd, ""); err != nil {
		return nil, err
	}
	if identity.User.Uid != "0" {
		if err := osidentity.RestrictPrivilegeGain(cmd); err != nil {
			return nil, err
		}
	}
	// Never inherit Agent environment/secrets, nor put transfer tokens in argv.
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		input.Close()
		output.Close()
		return nil, err
	}
	w := &fileWorker{
		username:   username,
		cmd:        cmd,
		input:      input,
		encoder:    json.NewEncoder(input),
		pending:    make(map[uint64]chan *filev1.AgentFileEvent),
		pendingIDs: make(map[string]struct{}),
		cancelling: make(map[uint64]chan struct{}),
		lastUsed:   time.Now(),
		done:       make(chan struct{}),
	}
	go func() {
		decoder := json.NewDecoder(output)
		for {
			var response workerResponse
			if err := decoder.Decode(&response); err != nil {
				break
			}
			if response.Cancelled {
				w.mu.Lock()
				ackCh := w.cancelling[response.Seq]
				delete(w.cancelling, response.Seq)
				w.mu.Unlock()
				if ackCh != nil {
					close(ackCh)
				}
				continue
			}
			if response.Event == nil {
				break
			}
			w.mu.Lock()
			ch := w.pending[response.Seq]
			ackCh := w.cancelling[response.Seq]
			delete(w.cancelling, response.Seq)
			w.mu.Unlock()
			if ackCh != nil {
				close(ackCh)
			}
			if ch != nil {
				select {
				case ch <- response.Event:
				default:
				}
			}
		}
		w.stop()
		_ = cmd.Wait()
	}()
	return w, nil
}

func (w *fileWorker) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	close(w.done)
	_ = w.input.Close()
	if w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
	}
}
