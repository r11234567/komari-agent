//go:build linux

package monitoring

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadProcStatHandlesLongInterruptLine(t *testing.T) {
	dir := t.TempDir()
	// >128 KiB intr line exceeds bufio.Scanner's default 64 KiB token limit.
	longIntr := "intr 12345 " + strings.Repeat("1 ", 70000)
	content := fmt.Sprintf("cpu  100 20 30 400 5 6 7 8 0 0\n%s\nctxt 999\nprocesses 42\n", longIntr)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	origHostProc := flags.HostProc
	flags.HostProc = dir
	t.Cleanup(func() { flags.HostProc = origHostProc })

	sample, err := readProcStat()
	if err != nil {
		t.Fatalf("readProcStat failed on >128 KiB line: %v", err)
	}
	if sample.interrupts != 12345 || sample.contextSwitch != 999 || sample.forks != 42 {
		t.Fatalf("unexpected sample: %+v", sample)
	}
}

func TestGetFromLspciTimesOut(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "lspci")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexec sleep 10\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	origTimeout := lspciCommandTimeout
	lspciCommandTimeout = 150 * time.Millisecond
	t.Cleanup(func() { lspciCommandTimeout = origTimeout })
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	start := time.Now()
	if got := getFromLspci(); got != "None" {
		t.Fatalf("getFromLspci() = %q, want None on timeout", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("getFromLspci blocked for %v despite timeout", elapsed)
	}
}
