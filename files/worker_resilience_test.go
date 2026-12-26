//go:build !windows

package files

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	filev1 "github.com/r11234567/komari-proto/gen/go/komari/file/v1"
)

func TestWorkerSingleRequestCancelPreservesSharedWorker(t *testing.T) {
	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()
	executor := NewExecutor(execCtx)
	defer executor.Close()

	pr, pw := io.Pipe()
	cmd := exec.CommandContext(execCtx, "sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	w := &fileWorker{
		username:   "fixture",
		cmd:        cmd,
		input:      pw,
		encoder:    json.NewEncoder(pw),
		pending:    make(map[uint64]chan *filev1.AgentFileEvent),
		pendingIDs: make(map[string]struct{}),
		cancelling: make(map[uint64]chan struct{}),
		lastUsed:   time.Now(),
		done:       make(chan struct{}),
	}
	executor.mu.Lock()
	executor.workers["workspace-c"] = w
	executor.mu.Unlock()

	received := make(chan string, 4)
	go func() {
		dec := json.NewDecoder(pr)
		for {
			var req workerRequest
			if err := dec.Decode(&req); err != nil {
				return
			}
			if req.Cancel {
				w.mu.Lock()
				ackCh := w.cancelling[req.Seq]
				delete(w.cancelling, req.Seq)
				w.mu.Unlock()
				if ackCh != nil {
					close(ackCh)
				}
				continue
			}
			received <- req.ID
			if req.ID == "fast-op" {
				w.mu.Lock()
				ch := w.pending[req.Seq]
				w.mu.Unlock()
				if ch != nil {
					ch <- &filev1.AgentFileEvent{RequestId: req.ID, Operation: req.Operation, Success: true}
				}
			}
		}
	}()

	reqCtx, reqCancel := context.WithCancel(execCtx)
	slowDone := make(chan *filev1.AgentFileEvent, 1)
	go func() {
		slowDone <- executor.Execute(reqCtx, "workspace-c", "fixture", "slow-op", filev1.FileOperation_FILE_OPERATION_LIST, map[string]any{"path": "/tmp"})
	}()
	select {
	case id := <-received:
		if id != "slow-op" {
			t.Fatalf("unexpected first request id %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow request did not reach worker")
	}

	reqCancel()
	if ev := <-slowDone; ev.Success {
		t.Fatal("cancelled request should not succeed")
	}

	w.mu.Lock()
	closed := w.closed
	w.mu.Unlock()
	if closed {
		t.Fatal("cancelling one request killed the shared workspace worker")
	}

	fast := executor.Execute(execCtx, "workspace-c", "fixture", "fast-op", filev1.FileOperation_FILE_OPERATION_LIST, map[string]any{"path": "/tmp"})
	if !fast.Success {
		t.Fatalf("sibling request failed after single-request cancel: %s", fast.Error)
	}
}

func TestServeWorkerCancelFreesAllFourSlots(t *testing.T) {
	orig := executeWorkerOp
	t.Cleanup(func() { executeWorkerOp = orig })

	started := make(chan string, 8)
	var inFifth atomic.Bool
	executeWorkerOp = func(ctx context.Context, scope string, op filev1.FileOperation, args map[string]any) *filev1.AgentFileEvent {
		id, _ := args["test_id"].(string)
		started <- id
		if id == "req-5" {
			inFifth.Store(true)
			return &filev1.AgentFileEvent{Operation: op, Success: true, Path: "ok"}
		}
		<-ctx.Done()
		return &filev1.AgentFileEvent{Operation: op, Error: ctx.Err().Error()}
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	enc := json.NewEncoder(inW)
	dec := json.NewDecoder(outR)

	workerDone := make(chan error, 1)
	go func() {
		workerDone <- ServeWorker(inR, outW)
		_ = outW.Close()
	}()

	// Fill all 4 worker concurrency slots with blocking requests.
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("req-%d", i)
		if err := enc.Encode(workerRequest{
			ID:        id,
			Seq:       uint64(i),
			Scope:     "ws",
			Operation: filev1.FileOperation_FILE_OPERATION_LIST,
			Args:      map[string]any{"test_id": id},
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 4; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("request %d did not start", i)
		}
	}

	respCh := make(chan workerResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		delivered := false
		for {
			var resp workerResponse
			if err := dec.Decode(&resp); err != nil {
				if !delivered {
					errCh <- err
				}
				return
			}
			if resp.Cancelled {
				continue
			}
			if !delivered {
				delivered = true
				respCh <- resp
			}
		}
	}()

	// Cancel all 4 requests; cancel frames must bypass slots and free all 4 slots.
	for i := 1; i <= 4; i++ {
		if err := enc.Encode(workerRequest{ID: fmt.Sprintf("req-%d", i), Seq: uint64(i), Cancel: true}); err != nil {
			t.Fatal(err)
		}
	}

	// Submit a 5th request; it must execute and reply promptly.
	if err := enc.Encode(workerRequest{
		ID:        "req-5",
		Seq:       5,
		Scope:     "ws",
		Operation: filev1.FileOperation_FILE_OPERATION_LIST,
		Args:      map[string]any{"test_id": "req-5"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()

	select {
	case err := <-errCh:
		t.Fatalf("failed reading 5th worker response: %v", err)
	case resp := <-respCh:
		if resp.ID != "req-5" || resp.Event == nil || !resp.Event.Success {
			t.Fatalf("unexpected 5th response: %+v", resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("5th request timed out; cancelled requests leaked worker slots")
	}
	if !inFifth.Load() {
		t.Fatal("5th request did not execute")
	}
	if err := <-workerDone; err != nil {
		t.Fatalf("ServeWorker returned error: %v", err)
	}
}

func TestCopyDeleteAndSearchRespectContextCancellation(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(src, "sample.txt")
	if err := os.WriteFile(filePath, []byte("alpha\nbeta\ngamma\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := copyPathContext(cancelledCtx, src, dst, true, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("copyPathContext err = %v, want context.Canceled", err)
	}
	if _, err := deletePathContext(cancelledCtx, src, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("deletePathContext err = %v, want context.Canceled", err)
	}
	if _, err := searchFilesContext(cancelledCtx, map[string]any{"path": src, "query": "beta", "content": true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("searchFilesContext err = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(filePath); err != nil {
		t.Fatalf("cancelled deletePathContext removed file: %v", err)
	}
}

func TestServeWorkerQueueLimitRejectsOverflow(t *testing.T) {
	orig := executeWorkerOp
	t.Cleanup(func() { executeWorkerOp = orig })

	release := make(chan struct{})
	executeWorkerOp = func(ctx context.Context, _ string, op filev1.FileOperation, _ map[string]any) *filev1.AgentFileEvent {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return &filev1.AgentFileEvent{Operation: op, Success: true}
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	enc := json.NewEncoder(inW)
	dec := json.NewDecoder(outR)

	workerDone := make(chan error, 1)
	go func() {
		workerDone <- ServeWorker(inR, outW)
		_ = outW.Close()
	}()

	total := maxWorkerQueuedRequests + 4
	go func() {
		for i := 1; i <= total; i++ {
			_ = enc.Encode(workerRequest{
				ID:        fmt.Sprintf("q-%d", i),
				Seq:       uint64(i),
				Scope:     "ws",
				Operation: filev1.FileOperation_FILE_OPERATION_LIST,
			})
		}
		_ = inW.Close()
	}()

	queueFull := 0
	for i := 0; i < total; i++ {
		var resp workerResponse
		if err := dec.Decode(&resp); err != nil {
			t.Fatalf("decode response %d: %v", i, err)
		}
		if resp.Event != nil && strings.Contains(resp.Event.Error, "queue is full") {
			queueFull++
			if queueFull == 1 {
				close(release)
			}
		}
	}
	if queueFull == 0 {
		t.Fatal("expected overflow requests to be rejected with queue is full")
	}
	if err := <-workerDone; err != nil {
		t.Fatalf("ServeWorker error: %v", err)
	}
}

type failOnSecondWrite struct {
	writes atomic.Int32
}

func (f *failOnSecondWrite) Write(p []byte) (int, error) {
	if f.writes.Add(1) >= 2 {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

func (f *failOnSecondWrite) Close() error { return nil }

func TestExecutorCancelEncodeFailureStopsWorker(t *testing.T) {
	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()
	executor := NewExecutor(execCtx)
	defer executor.Close()

	cmd := exec.CommandContext(execCtx, "sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	fw := &failOnSecondWrite{}
	w := &fileWorker{
		username:   "fixture",
		cmd:        cmd,
		input:      fw,
		encoder:    json.NewEncoder(fw),
		pending:    make(map[uint64]chan *filev1.AgentFileEvent),
		pendingIDs: make(map[string]struct{}),
		cancelling: make(map[uint64]chan struct{}),
		lastUsed:   time.Now(),
		done:       make(chan struct{}),
	}
	executor.mu.Lock()
	executor.workers["ws-encode-fail"] = w
	executor.mu.Unlock()

	reqCtx, reqCancel := context.WithCancel(execCtx)
	go func() {
		time.Sleep(30 * time.Millisecond)
		reqCancel()
	}()
	ev := executor.Execute(reqCtx, "ws-encode-fail", "fixture", "req-enc", filev1.FileOperation_FILE_OPERATION_LIST, nil)
	if ev.Success {
		t.Fatal("expected cancelled request to fail")
	}
	w.mu.Lock()
	closed := w.closed
	w.mu.Unlock()
	if !closed {
		t.Fatal("worker must be stopped when cancel frame encode fails")
	}
}

func TestExecutorSameRequestIDRetryIsolation(t *testing.T) {
	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()
	executor := NewExecutor(execCtx)
	defer executor.Close()

	pr, pw := io.Pipe()
	cmd := exec.CommandContext(execCtx, "sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	w := &fileWorker{
		username:   "fixture",
		cmd:        cmd,
		input:      pw,
		encoder:    json.NewEncoder(pw),
		pending:    make(map[uint64]chan *filev1.AgentFileEvent),
		pendingIDs: make(map[string]struct{}),
		cancelling: make(map[uint64]chan struct{}),
		lastUsed:   time.Now(),
		done:       make(chan struct{}),
	}
	executor.mu.Lock()
	executor.workers["ws-retry"] = w
	executor.mu.Unlock()

	var firstSeq atomic.Uint64
	secondReady := make(chan struct{}, 1)
	go func() {
		dec := json.NewDecoder(pr)
		for {
			var req workerRequest
			if err := dec.Decode(&req); err != nil {
				return
			}
			if req.Cancel {
				w.mu.Lock()
				ackCh := w.cancelling[req.Seq]
				delete(w.cancelling, req.Seq)
				w.mu.Unlock()
				if ackCh != nil {
					close(ackCh)
				}
				continue
			}
			if firstSeq.Load() == 0 {
				firstSeq.Store(req.Seq)
				continue
			}
			secondReady <- struct{}{}
			// Stale response carrying the OLD sequence must NOT be routed to the retry.
			w.mu.Lock()
			staleCh := w.pending[firstSeq.Load()]
			newCh := w.pending[req.Seq]
			w.mu.Unlock()
			if staleCh != nil {
				staleCh <- &filev1.AgentFileEvent{RequestId: req.ID, Path: "stale"}
			}
			if newCh != nil {
				newCh <- &filev1.AgentFileEvent{RequestId: req.ID, Success: true, Path: "fresh"}
			}
		}
	}()

	ctx1, cancel1 := context.WithCancel(execCtx)
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel1()
	}()
	ev1 := executor.Execute(ctx1, "ws-retry", "fixture", "same-id", filev1.FileOperation_FILE_OPERATION_LIST, nil)
	if ev1.Success {
		t.Fatal("first cancelled attempt must fail")
	}

	ev2 := executor.Execute(execCtx, "ws-retry", "fixture", "same-id", filev1.FileOperation_FILE_OPERATION_LIST, nil)
	<-secondReady
	if !ev2.Success || ev2.Path != "fresh" {
		t.Fatalf("retry received wrong response: %+v", ev2)
	}
}

func TestExecutorStuckWorkerRestartedAfterCancelGracePeriod(t *testing.T) {
	origGrace := workerCancelGracePeriod
	workerCancelGracePeriod = 60 * time.Millisecond
	t.Cleanup(func() { workerCancelGracePeriod = origGrace })

	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()
	executor := NewExecutor(execCtx)
	defer executor.Close()

	pr, pw := io.Pipe()
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	cmd := exec.CommandContext(execCtx, "sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	w := &fileWorker{
		username:   "fixture",
		cmd:        cmd,
		input:      pw,
		encoder:    json.NewEncoder(pw),
		pending:    make(map[uint64]chan *filev1.AgentFileEvent),
		pendingIDs: make(map[string]struct{}),
		cancelling: make(map[uint64]chan struct{}),
		lastUsed:   time.Now(),
		done:       make(chan struct{}),
	}
	executor.mu.Lock()
	executor.workers["ws-stuck"] = w
	executor.mu.Unlock()

	reqCtx, reqCancel := context.WithCancel(execCtx)
	go func() {
		time.Sleep(20 * time.Millisecond)
		reqCancel()
	}()
	ev := executor.Execute(reqCtx, "ws-stuck", "fixture", "stuck-op", filev1.FileOperation_FILE_OPERATION_LIST, nil)
	if ev.Success {
		t.Fatal("cancelled stuck request must fail")
	}

	select {
	case <-w.done:
	case <-time.After(1 * time.Second):
		t.Fatal("stuck worker was not stopped after cancel grace period elapsed")
	}
}

func TestServeWorkerCancelsAndWaitsOnCorruptJSON(t *testing.T) {
	orig := executeWorkerOp
	t.Cleanup(func() { executeWorkerOp = orig })

	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	allowExit := make(chan struct{})
	var exited atomic.Bool

	executeWorkerOp = func(ctx context.Context, scope string, op filev1.FileOperation, args map[string]any) *filev1.AgentFileEvent {
		started <- struct{}{}
		<-ctx.Done()
		cancelled <- struct{}{}
		<-allowExit
		exited.Store(true)
		return &filev1.AgentFileEvent{Operation: op, Error: ctx.Err().Error()}
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { _, _ = io.Copy(io.Discard, outR) }()

	workerDone := make(chan error, 1)
	go func() {
		workerDone <- ServeWorker(inR, outW)
		_ = outW.Close()
	}()

	enc := json.NewEncoder(inW)
	if err := enc.Encode(workerRequest{
		ID:        "req-block",
		Seq:       1,
		Scope:     "ws",
		Operation: filev1.FileOperation_FILE_OPERATION_LIST,
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking worker operation did not start")
	}

	if _, err := inW.Write([]byte("{corrupt-json")); err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()

	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeWorker did not cancel active request on corrupt JSON")
	}

	select {
	case err := <-workerDone:
		t.Fatalf("ServeWorker returned early before active task finished: err=%v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(allowExit)
	select {
	case err := <-workerDone:
		if err == nil {
			t.Fatal("expected decode error from ServeWorker")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeWorker did not exit after cancelled task completed")
	}
	if !exited.Load() {
		t.Fatal("expected active task to finish before ServeWorker returned")
	}
}
