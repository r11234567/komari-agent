package trafficwatch

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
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
	waitForObserved(t, w, st.Ino, "user-1000:sessions")
	if err := os.Remove(childScope); err != nil {
		t.Fatal(err)
	}
	if err := w.refreshNames(time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if got := w.groupName(st.Ino); got != "user-1000:sessions" {
		t.Fatalf("nested scope inode %d resolved to %q, want user-1000:sessions", st.Ino, got)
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
		{filepath.Join(root, "user.slice", "user-1000.slice", "session-9.scope"), "user-1000:sessions"},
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

func TestCgroupMkdirSpecLoads(t *testing.T) {
	for name, raw := range map[string][]byte{"bpfel": cgroupMkdirLE, "bpfeb": cgroupMkdirBE} {
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("%s spec failed to load: %v", name, err)
		}
		if spec.Programs["trace_cgroup_mkdir"] == nil {
			t.Fatalf("%s missing trace_cgroup_mkdir program", name)
		}
		if spec.Maps["cgroup_paths"] == nil {
			t.Fatalf("%s missing cgroup_paths map", name)
		}
	}
}

func TestValidateCgroupMkdirFormat(t *testing.T) {
	valid := `name: cgroup_mkdir
ID: 234
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:int root;	offset:8;	size:4;	signed:1;
	field:int level;	offset:12;	size:4;	signed:1;
	field:u64 id;	offset:16;	size:8;	signed:0;
	field:__data_loc char[] path;	offset:24;	size:4;	signed:1;
`
	if err := validateCgroupMkdirFormat(valid); err != nil {
		t.Fatalf("expected valid format to pass: %v", err)
	}
	shifted := strings.ReplaceAll(valid, "offset:24;", "offset:28;")
	if err := validateCgroupMkdirFormat(shifted); err == nil {
		t.Fatal("expected shifted path offset to fail")
	}
	if err := validateCgroupMkdirFormat("format:\n"); err == nil {
		t.Fatal("expected empty format to fail")
	}
}

func TestWorkloadLabelNormalization(t *testing.T) {
	panelRe := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,95}$`)
	root := "/sys/fs/cgroup"
	cases := []struct {
		path string
		want string
	}{
		{filepath.Join(root, "user.slice", "user-1000.slice", "session-12.scope"), "user-1000:sessions"},
		{filepath.Join(root, "session-42.scope"), "session-user.scope"},
		{filepath.Join(root, "system.slice", "run-r12ab34cd.scope"), "systemd-run.scope"},
		{filepath.Join(root, "system.slice", "run-p123-i456.scope"), "systemd-run.scope"},
		{filepath.Join(root, "system.slice", "sshd@12-1.2.3.4:22-5.6.7.8:1234.service"), "sshd@.service"},
		{filepath.Join(root, "system.slice", "systemd-coredump@0-123-0.service"), "systemd-coredump@.service"},
		{filepath.Join(root, "system.slice", "dropbear@42-1.2.3.4:22.service"), "dropbear@.service"},
		{filepath.Join(root, "system.slice", "xray@hk.service"), "xray@hk.service"},
		{filepath.Join(root, "user.slice", "user-1000.slice", "user@1000.service"), "user@1000.service"},
	}
	for _, tc := range cases {
		got := workloadLabel(root, tc.path, 12345)
		if got != tc.want {
			t.Fatalf("workloadLabel(%q) = %q, want %q", tc.path, got, tc.want)
		}
		if !panelRe.MatchString(got) {
			t.Fatalf("workloadLabel(%q) = %q violates panel workload regex", tc.path, got)
		}
	}
	for _, label := range []string{"user-1000:sessions", "session-user.scope", "systemd-run.scope", unknownCgroupLabel} {
		if !ambiguousWorkload(label) {
			t.Fatalf("expected %q to be treated as ambiguousWorkload", label)
		}
	}
}

func TestShouldWatchCgroupDirDeepHierarchy(t *testing.T) {
	root := "/sys/fs/cgroup"
	for _, rel := range []string{
		"user.slice",
		"user.slice/user-1000.slice",
		"user.slice/user-1000.slice/user@1000.service",
		"user.slice/user-1000.slice/user@1000.service/app.slice",
		"machine.slice/libpod-parent.slice/nested.slice/inner.slice",
	} {
		if !shouldWatchCgroupDir(root, filepath.Join(root, filepath.FromSlash(rel))) {
			t.Fatalf("expected %q to be watched", rel)
		}
	}
}

func TestResolveTracedNameCachesAndAvoidsIncompleteExchange(t *testing.T) {
	now := time.Now()
	lookups := 0
	w := &workloadsCollector{
		root: "/sys/fs/cgroup",
		cgroupTrace: &cgroupTracer{
			lookupFn: func(id uint64, _ string) (string, bool) {
				lookups++
				if id == 777 {
					return "komari-trust-renew-komari-agent.service", true
				}
				return "", false
			},
		},
		names: make(map[uint64]string),
		seen:  make(map[uint64]time.Time),
	}
	if got := w.resolveTracedName(777, now); got != "komari-trust-renew-komari-agent.service" {
		t.Fatalf("resolveTracedName(777) = %q", got)
	}
	if w.names[777] != "komari-trust-renew-komari-agent.service" || !w.seen[777].Equal(now) {
		t.Fatalf("expected traced label to be cached in w.names and w.seen, got names=%q seen=%v", w.names[777], w.seen[777])
	}
	// Cached hit must not re-query cgroupTrace.
	if got := w.groupName(777); got != "komari-trust-renew-komari-agent.service" {
		t.Fatalf("groupName(777) = %q", got)
	}
	if lookups != 1 {
		t.Fatalf("expected 1 cgroupTrace lookup after caching, got %d", lookups)
	}
	// Root cgroup (id=1) resolves to "root-cgroup", never unknownCgroupLabel.
	if got := w.groupName(1); got != "root-cgroup" || got == unknownCgroupLabel {
		t.Fatalf("groupName(1) = %q, want root-cgroup", got)
	}
	// Unresolved ID still resolves to unknownCgroupLabel.
	if got := w.groupName(999); got != unknownCgroupLabel {
		t.Fatalf("groupName(999) = %q, want %q", got, unknownCgroupLabel)
	}
	// Cache pruning respects maxCachedCgroups when inserting traced entries.
	w2 := &workloadsCollector{
		root: "/sys/fs/cgroup",
		cgroupTrace: &cgroupTracer{
			lookupFn: func(id uint64, _ string) (string, bool) {
				return fmt.Sprintf("ephemeral-%d.service", id), true
			},
		},
		names: make(map[uint64]string),
		seen:  make(map[uint64]time.Time),
	}
	for i := 0; i < maxCachedCgroups+5; i++ {
		w2.names[uint64(1000+i)] = fmt.Sprintf("old-%d.service", i)
		w2.seen[uint64(1000+i)] = now.Add(-time.Duration(i+1) * time.Second)
	}
	if got := w2.resolveTracedName(424242, now); got != "ephemeral-424242.service" {
		t.Fatalf("resolveTracedName overflow case got %q", got)
	}
	if len(w2.names) > maxCachedCgroups {
		t.Fatalf("cache exceeded maxCachedCgroups: %d > %d", len(w2.names), maxCachedCgroups)
	}
}
