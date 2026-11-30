package terminal

import (
	"errors"
	"golang.org/x/sys/unix"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Only an approved terminal can get a child scope, and only under the Agent's
// own service. Telemetry helpers never create a cgroup or move any workload.
type sessionScope struct {
	dir string
	fd  *os.File
}

func prepareSessionScope(cmd *exec.Cmd) *sessionScope {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil
	}
	var member string
	for _, line := range strings.Split(string(raw), "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok {
			member = path
			break
		}
	}
	if !strings.HasPrefix(member, "/") || filepath.Clean(member) != member || !strings.HasSuffix(member, ".service") {
		return nil
	}
	parent := filepath.Join("/sys/fs/cgroup", member)
	var st unix.Statfs_t
	if unix.Statfs(parent, &st) != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil
	}
	dir, err := os.MkdirTemp(parent, "webssh-")
	if err != nil {
		return nil
	}
	fd, err := os.Open(dir)
	if err != nil {
		_ = os.Remove(dir)
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.kill")); err != nil {
		fd.Close()
		_ = os.Remove(dir)
		return nil
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = int(fd.Fd())
	return &sessionScope{dir, fd}
}
func unsupportedSessionScope(e error) bool {
	return errors.Is(e, unix.EPERM) || errors.Is(e, unix.EACCES) || errors.Is(e, unix.EINVAL) || errors.Is(e, unix.ENOSYS) || errors.Is(e, unix.EOPNOTSUPP) || errors.Is(e, unix.EBUSY)
}
func (s *sessionScope) close() {
	defer s.fd.Close()
	// Address the original directory by fd, never signal a reused process ID.
	fd, e := unix.Openat(int(s.fd.Fd()), "cgroup.kill", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if e == nil {
		_, e = unix.Write(fd, []byte("1"))
		unix.Close(fd)
	}
	if e != nil && !errors.Is(e, unix.ENOENT) {
		log.Printf("WebSSH session scope cleanup: %v", e)
	}
	for i := 0; i < 25; i++ {
		e = os.Remove(s.dir)
		if e == nil || errors.Is(e, os.ErrNotExist) {
			return
		}
		if !errors.Is(e, unix.EBUSY) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	log.Printf("WebSSH session scope removal: %v", e)
}
