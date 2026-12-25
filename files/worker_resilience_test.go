//go:build !windows

package files

import (
	"context"
	"encoding/json"
	"io"
	"os/exec"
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
