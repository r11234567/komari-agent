package trafficwatch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitForObserved(t *testing.T, w *workloadsCollector, ino uint64, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = w.drainObserved(time.Now())
		if got := w.names[ino]; got == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for inode %d -> %q, got %q", ino, want, w.names[ino])
}

func TestCgroupWatcherCapturesShortLivedOneshotCycles(t *testing.T) {
	root := t.TempDir()
	sliceDir := filepath.Join(root, "system.slice")
	if err := os.Mkdir(sliceDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cw, err := startCgroupWatcher(root)
	if err != nil {
		t.Fatal(err)
	}
	defer cw.Close()

	w := &workloadsCollector{
		root:    root,
		watcher: cw,
		names:   make(map[uint64]string),
		seen:    make(map[uint64]time.Time),
	}

	const unitName = "komari-trust-renew-komari-agent.service"
	unitDir := filepath.Join(sliceDir, unitName)
	var seenInos []uint64
	for i := 0; i < 6; i++ {
		if err := os.Mkdir(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(unitDir, &st); err != nil {
			t.Fatal(err)
		}
		seenInos = append(seenInos, st.Ino)
		waitForObserved(t, w, st.Ino, unitName)
		if err := os.Remove(unitDir); err != nil {
			t.Fatal(err)
		}
	}

	if err := w.refreshNames(time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	for _, ino := range seenInos {
		if got := w.groupName(ino); got != unitName {
			t.Fatalf("deleted oneshot cgroup inode %d resolved to %q, want %q", ino, got, unitName)
		}
	}
}

func TestCgroupWatcherNestedSliceRace(t *testing.T) {
	root := t.TempDir()
	userSlice := filepath.Join(root, "user.slice")
	if err := os.Mkdir(userSlice, 0o755); err != nil {
		t.Fatal(err)
	}

	cw, err := startCgroupWatcher(root)
	if err != nil {
		t.Fatal(err)
	}
	defer cw.Close()

	w := &workloadsCollector{
		root:    root,
		watcher: cw,
		names:   make(map[uint64]string),
		seen:    make(map[uint64]time.Time),
	}

	nestedSlice := filepath.Join(userSlice, "user-1000.slice")
	childScope := filepath.Join(nestedSlice, "session-42.scope")
	if err := os.Mkdir(nestedSlice, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(childScope, 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(childScope, &st); err != nil {
		t.Fatal(err)
	}
	waitForObserved(t, w, st.Ino, "session-42.scope")
	if err := os.Remove(childScope); err != nil {
		t.Fatal(err)
	}
	if err := w.refreshNames(time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if got := w.groupName(st.Ino); got != "session-42.scope" {
		t.Fatalf("nested scope inode %d resolved to %q, want session-42.scope", st.Ino, got)
	}
}

func TestGroupNameFallbackCollapsesUnresolvedCgroups(t *testing.T) {
	w := &workloadsCollector{names: make(map[uint64]string)}
	if got := w.groupName(1); got != "root-cgroup" {
		t.Fatalf("root inode got %q, want root-cgroup", got)
	}
	for _, id := range []uint64{92276, 127000, 139877} {
		if got := w.groupName(id); got != unknownCgroupLabel {
			t.Fatalf("unresolved inode %d got %q, want %q", id, got, unknownCgroupLabel)
		}
	}
	if !ambiguousWorkload(unknownCgroupLabel) {
		t.Fatalf("%q must remain ambiguous so socket program breakdown is collected", unknownCgroupLabel)
	}
	parents := map[string]Traffic{unknownCgroupLabel: {RX: 100, TX: 200}}
	counted := map[string]Traffic{unknownCgroupLabel: {RX: 100, TX: 200}}
	if !programCoverageMatches(parents, counted) {
		t.Fatal("programCoverageMatches rejected matching cgroup-unknown totals")
	}
}

func TestWorkloadLabelStability(t *testing.T) {
	root := "/sys/fs/cgroup"
	dockerID := strings.Repeat("a", 64)
	cases := []struct {
		path string
		want string
	}{
		{root, "root-cgroup"},
		{filepath.Join(root, "system.slice", "komari-trust-renew-komari-agent.service"), "komari-trust-renew-komari-agent.service"},
		{filepath.Join(root, "user.slice", "user-1000.slice", "session-9.scope"), "session-9.scope"},
		{filepath.Join(root, "system.slice"), "system.slice"},
		{filepath.Join(root, "system.slice", "docker", dockerID), "docker-" + dockerID + ".scope"},
		{filepath.Join(root, "custom-pool"), "cgroup-custom-pool"},
	}
	for _, tc := range cases {
		a := workloadLabel(root, tc.path, 1001)
		b := workloadLabel(root, tc.path, 9999)
		if a != tc.want || b != tc.want {
			t.Fatalf("workloadLabel(%q) = (%q, %q), want %q", tc.path, a, b, tc.want)
		}
	}
}

func TestRefreshNamesRetentionAndNewestEviction(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	w := &workloadsCollector{
		root:  root,
		names: make(map[uint64]string),
		seen:  make(map[uint64]time.Time),
	}

	// Expired entry must be dropped.
	w.names[10] = "expired.service"
	w.seen[10] = now.Add(-cachedCgroupTTL - time.Second)

	// Recently exited entry must survive when it is among the newest entries.
	w.names[11] = "fresh.service"
	w.seen[11] = now.Add(-100 * time.Millisecond)

	// Wanted entry must survive even when over capacity with older timestamp.
	const wantedID = uint64(20)
	w.names[wantedID] = "wanted.service"
	w.seen[wantedID] = now.Add(-5 * time.Minute)

	// Fill beyond maxCachedCgroups with older entries so oldest non-wanted entries get evicted.
	for i := 0; i < maxCachedCgroups+20; i++ {
		id := uint64(1000 + i)
		w.names[id] = fmt.Sprintf("svc-%d.service", i)
		w.seen[id] = now.Add(-time.Duration(maxCachedCgroups+20-i+1000) * time.Millisecond)
	}

	if err := w.refreshNames(now, map[uint64]bool{wantedID: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.names[10]; ok {
		t.Fatal("expired entry was not evicted")
	}
	if w.names[11] != "fresh.service" {
		t.Fatalf("fresh entry missing: %q", w.names[11])
	}
	if w.names[wantedID] != "wanted.service" {
		t.Fatalf("wanted entry evicted: %q", w.names[wantedID])
	}
	if len(w.names) > maxCachedCgroups {
		t.Fatalf("cache exceeded maxCachedCgroups: %d > %d", len(w.names), maxCachedCgroups)
	}
	// The oldest synthetic entry (id=1000) should have been evicted while the newest remains.
	if _, ok := w.names[1000]; ok {
		t.Fatal("oldest non-wanted entry should have been evicted")
	}
	newestID := uint64(1000 + maxCachedCgroups + 19)
	if w.names[newestID] == "" {
		t.Fatalf("newest entry %d should have been retained", newestID)
	}
}

func TestCgroupWatcherCloseIdempotent(t *testing.T) {
	var nilWatcher *cgroupWatcher
	nilWatcher.Close()

	root := t.TempDir()
	cw, err := startCgroupWatcher(root)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		cw.Close()
		cw.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cgroupWatcher.Close hung")
	}
}
