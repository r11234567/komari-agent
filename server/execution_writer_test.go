package server

import (
	"testing"
	"time"

	execv1 "github.com/r11234567/komari-proto/gen/go/komari/exec/v1"
)

func TestExecutionWriterUnblocksWhenDoneClosed(t *testing.T) {
	done := make(chan struct{})
	full := make(chan ExecutionOutput) // unbuffered, no reader
	writer := executionWriter{
		stream: execv1.OutputStream_OUTPUT_STREAM_STDOUT,
		output: full,
		done:   done,
	}
	close(done)

	written := make(chan int, 1)
	go func() {
		n, _ := writer.Write([]byte("hello"))
		written <- n
	}()

	select {
	case n := <-written:
		if n != 5 {
			t.Fatalf("written = %d, want 5", n)
		}
	case <-time.After(time.Second):
		t.Fatal("executionWriter.Write blocked after done channel closed")
	}
}
