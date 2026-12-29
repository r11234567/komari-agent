package trafficwatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	unknownCgroupLabel = "cgroup-unknown"
	maxCachedCgroups   = 4096
	cachedCgroupTTL    = 10 * time.Minute
	maxCgroupWatches   = 1024
)

var (
	userSliceRe        = regexp.MustCompile(`^user-(\d+)\.slice$`)
	sessionScopeRe     = regexp.MustCompile(`^session-\d+\.scope$`)
	systemdRunScopeRe  = regexp.MustCompile(`^run-(?:r[0-9a-f]+|p\d+-i\d+)\.scope$`)
	connTemplateUnitRe = regexp.MustCompile(`^([a-zA-Z0-9_.-]+)@\d+-[^/]+\.service$`)
)

func normalizeDynamicLabel(label string, parts []string) string {
	if sessionScopeRe.MatchString(label) {
		for _, part := range parts {
			if m := userSliceRe.FindStringSubmatch(part); len(m) == 2 {
				return "user-" + m[1] + ":sessions"
			}
		}
		return "session-user.scope"
	}
	if systemdRunScopeRe.MatchString(label) {
		return "systemd-run.scope"
	}
	if strings.HasPrefix(label, "sshd@") && strings.HasSuffix(label, ".service") {
		return "sshd@.service"
	}
	if strings.HasPrefix(label, "systemd-coredump@") && strings.HasSuffix(label, ".service") {
		return "systemd-coredump@.service"
	}
	if m := connTemplateUnitRe.FindStringSubmatch(label); len(m) == 2 && m[1] != "user" {
		return m[1] + "@.service"
	}
	return label
}

type observedCgroup struct {
	label string
	seen  time.Time
}

// workloadLabel converts a cgroup directory path into a stable workload name.
// It deliberately avoids embedding volatile cgroup inode numbers so ephemeral
// cgroups recreated at the same path aggregate into a single entry.
func workloadLabel(root, path string, _ uint64) string {
	if path == root {
		return "root-cgroup"
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return unknownCgroupLabel
	}
	parts := strings.Split(rel, string(filepath.Separator))
	label := ""
	for i, part := range parts {
		if i > 0 && parts[i-1] == "docker" && containerID.MatchString(part) {
			label = "docker-" + part + ".scope"
			break
		}
		if strings.HasSuffix(part, ".service") || strings.HasSuffix(part, ".scope") || (label == "" && strings.HasSuffix(part, ".slice")) {
			label = part
		}
	}
	if label == "" {
		if leaf := filepath.Base(rel); leaf != "" && leaf != "." && leaf != string(filepath.Separator) {
			label = "cgroup-" + leaf
		} else {
			return unknownCgroupLabel
		}
	}
	label = normalizeDynamicLabel(label, parts)
	label = unsafeWorkloadName.ReplaceAllString(label, "_")
	if label == "" {
		return unknownCgroupLabel
	}
	if label[0] == '_' || strings.ContainsRune(".@:-", rune(label[0])) {
		label = "unit-" + label
	}
	return label[:min(len(label), 96)]
}

func shouldWatchCgroupDir(root, dir string) bool {
	if dir == root {
		return true
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	depth := len(parts)
	if depth > 6 {
		return false
	}
	base := parts[depth-1]
	if depth == 1 {
		return !strings.HasSuffix(base, ".service") && !strings.HasSuffix(base, ".scope")
	}
	return strings.HasSuffix(base, ".slice") ||
		base == "docker" ||
		base == "containerd" ||
		strings.HasPrefix(base, "kubepods") ||
		(strings.HasPrefix(base, "user@") && strings.HasSuffix(base, ".service"))
}

// cgroupWatcher listens to cgroup directory creation events via inotify so
// short-lived Type=oneshot units (such as komari-trust-renew-*.service) are
// mapped to their unit names before systemd removes their cgroup directories.
type cgroupWatcher struct {
	root string

	ifd   int
	wakeR int
	wakeW int

	wdToPath map[int]string
	pathToWd map[string]int

	mu       sync.Mutex
	observed map[uint64]observedCgroup
	overflow bool

	done      chan struct{}
	closeOnce sync.Once
}

func startCgroupWatcher(root string) (*cgroupWatcher, error) {
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	var pipeFds [2]int
	if err := unix.Pipe2(pipeFds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		_ = unix.Close(ifd)
		return nil, err
	}
	cw := &cgroupWatcher{
		root:     root,
		ifd:      ifd,
		wakeR:    pipeFds[0],
		wakeW:    pipeFds[1],
		wdToPath: make(map[int]string),
		pathToWd: make(map[string]int),
		observed: make(map[uint64]observedCgroup),
		done:     make(chan struct{}),
	}
	now := time.Now()
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path != root && errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		if shouldWatchCgroupDir(root, path) {
			cw.addWatch(path)
		}
		cw.recordPath(path, now)
		return nil
	})
	if err != nil {
		_ = unix.Close(cw.ifd)
		_ = unix.Close(cw.wakeR)
		_ = unix.Close(cw.wakeW)
		return nil, err
	}
	go cw.run()
	return cw, nil
}

func (cw *cgroupWatcher) addWatch(dir string) {
	if _, exists := cw.pathToWd[dir]; exists {
		return
	}
	if len(cw.pathToWd) >= maxCgroupWatches {
		cw.mu.Lock()
		cw.overflow = true
		cw.mu.Unlock()
		return
	}
	mask := uint32(unix.IN_CREATE | unix.IN_MOVED_TO | unix.IN_ONLYDIR | unix.IN_DELETE_SELF)
	wd, err := unix.InotifyAddWatch(cw.ifd, dir, mask)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			cw.mu.Lock()
			cw.overflow = true
			cw.mu.Unlock()
		}
		return
	}
	if oldPath, existed := cw.wdToPath[wd]; existed && oldPath != dir {
		delete(cw.pathToWd, oldPath)
	}
	cw.wdToPath[wd] = dir
	cw.pathToWd[dir] = wd
}

func (cw *cgroupWatcher) removeWatch(wd int, callRm bool) {
	if dir, ok := cw.wdToPath[wd]; ok {
		delete(cw.pathToWd, dir)
		delete(cw.wdToPath, wd)
	}
	if callRm {
		_, _ = unix.InotifyRmWatch(cw.ifd, uint32(wd))
	}
}

func (cw *cgroupWatcher) recordPath(path string, at time.Time) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return
	}
	label := workloadLabel(cw.root, path, st.Ino)
	cw.recordObserved(st.Ino, label, at)
}

func (cw *cgroupWatcher) recordObserved(ino uint64, label string, at time.Time) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if _, exists := cw.observed[ino]; !exists && len(cw.observed) >= maxCachedCgroups {
		var oldestKey uint64
		var oldestTime time.Time
		hasOldest := false
		for k, v := range cw.observed {
			if !hasOldest || v.seen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.seen
				hasOldest = true
			}
		}
		if hasOldest {
			delete(cw.observed, oldestKey)
		}
		cw.overflow = true
	}
	cw.observed[ino] = observedCgroup{label: label, seen: at}
}

func (cw *cgroupWatcher) drain() (map[uint64]observedCgroup, bool) {
	if cw == nil {
		return nil, false
	}
	cw.mu.Lock()
	defer cw.mu.Unlock()
	overflow := cw.overflow
	cw.overflow = false
	if len(cw.observed) == 0 {
		return nil, overflow
	}
	out := cw.observed
	cw.observed = make(map[uint64]observedCgroup)
	return out, overflow
}

func (cw *cgroupWatcher) scanImmediateChildren(dir string, at time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		child := filepath.Join(dir, entry.Name())
		cw.recordPath(child, at)
		if shouldWatchCgroupDir(cw.root, child) {
			cw.addWatch(child)
			cw.scanImmediateChildren(child, at)
		}
	}
}

func (cw *cgroupWatcher) handleEvents(buf []byte) {
	const headerSize = unix.SizeofInotifyEvent
	offset := 0
	now := time.Now()
	for offset+headerSize <= len(buf) {
		wd := int(int32(binary.NativeEndian.Uint32(buf[offset : offset+4])))
		mask := binary.NativeEndian.Uint32(buf[offset+4 : offset+8])
		nameLen := int(binary.NativeEndian.Uint32(buf[offset+12 : offset+16]))
		offset += headerSize
		if nameLen < 0 || offset+nameLen > len(buf) {
			break
		}
		var name string
		if nameLen > 0 {
			rawName := bytes.TrimRight(buf[offset:offset+nameLen], "\x00")
			name = string(rawName)
			offset += nameLen
		}
		if mask&unix.IN_Q_OVERFLOW != 0 {
			cw.mu.Lock()
			cw.overflow = true
			cw.mu.Unlock()
		}
		if mask&(unix.IN_IGNORED|unix.IN_DELETE_SELF) != 0 {
			cw.removeWatch(wd, mask&unix.IN_IGNORED == 0)
			continue
		}
		if name == "" || mask&unix.IN_ISDIR == 0 || mask&(unix.IN_CREATE|unix.IN_MOVED_TO) == 0 {
			continue
		}
		parent, ok := cw.wdToPath[wd]
		if !ok {
			continue
		}
		child := filepath.Join(parent, name)
		cw.recordPath(child, now)
		if shouldWatchCgroupDir(cw.root, child) {
			cw.addWatch(child)
			cw.scanImmediateChildren(child, now)
		}
	}
}

func (cw *cgroupWatcher) run() {
	defer close(cw.done)
	fds := []unix.PollFd{
		{Fd: int32(cw.ifd), Events: unix.POLLIN},
		{Fd: int32(cw.wakeR), Events: unix.POLLIN},
	}
	buf := make([]byte, 32*1024)
	for {
		_, err := unix.Poll(fds, -1)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return
		}
		if fds[1].Revents != 0 {
			return
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		for {
			n, readErr := unix.Read(cw.ifd, buf)
			if n > 0 {
				cw.handleEvents(buf[:n])
			}
			if readErr != nil {
				if errors.Is(readErr, syscall.EAGAIN) || errors.Is(readErr, syscall.EWOULDBLOCK) {
					break
				}
				if errors.Is(readErr, syscall.EINTR) {
					continue
				}
				return
			}
			if n == 0 {
				return
			}
		}
	}
}

func (cw *cgroupWatcher) Close() {
	if cw == nil {
		return
	}
	cw.closeOnce.Do(func() {
		_, _ = unix.Write(cw.wakeW, []byte{1})
		<-cw.done
		_ = unix.Close(cw.ifd)
		_ = unix.Close(cw.wakeR)
		_ = unix.Close(cw.wakeW)
	})
}
