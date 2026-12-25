//go:build !windows

package files

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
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
		username: "fixture",
		cmd:      cmd,
		input:    pw,
		encoder:  json.NewEncoder(pw),
		pending:  make(map[string]chan *filev1.AgentFileEvent),
		lastUsed: time.Now(),
		done:     make(chan struct{}),
	}
	executor.mu.Lock()
	executor.workers["workspace-c"] = w
	executor.mu.Unlock()

	received := make(chan string, 2)
	go func() {
		dec := json.NewDecoder(pr)
		for {
			var req workerRequest
			if err := dec.Decode(&req); err != nil {
				return
			}
			received <- req.ID
			if req.ID == "fast-op" {
				w.mu.Lock()
				ch := w.pending[req.ID]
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

	// Cancel all 4 requests; cancel frames must bypass slots and free all 4 slots.
	for i := 1; i <= 4; i++ {
		if err := enc.Encode(workerRequest{ID: fmt.Sprintf("req-%d", i), Cancel: true}); err != nil {
			t.Fatal(err)
		}
	}

	// Submit a 5th request; it must execute and reply promptly.
	if err := enc.Encode(workerRequest{
		ID:        "req-5",
		Scope:     "ws",
		Operation: filev1.FileOperation_FILE_OPERATION_LIST,
		Args:      map[string]any{"test_id": "req-5"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()

	respCh := make(chan workerResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		var resp workerResponse
		if err := dec.Decode(&resp); err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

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
