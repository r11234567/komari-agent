//go:build linux || darwin || freebsd

package hostops

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// isDebianStaffLocalDir allows Debian's default 02775 root:staff permissions
// on /usr/local, /usr/local/bin, and /usr/local/sbin so standard Debian/Ubuntu
// host-tool installs pass path verification.
// Security assumption: the local "staff" group must remain trusted and must not
// include the unprivileged agent service account or untrusted users.
func isDebianStaffLocalDir(p string, st os.FileInfo, uid, gid uint32) bool {
	if p != "/usr/local" && p != "/usr/local/bin" && p != "/usr/local/sbin" {
		return false
	}
	if !st.IsDir() || uid != 0 || st.Mode().Perm()&0o002 != 0 || st.Mode()&os.ModeSymlink != 0 {
		return false
	}
	grp, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
	return err == nil && grp.Name == "staff"
}

// Every ancestor matters: a root-owned file inside an agent-writable directory
// can still be replaced. Symlinks are rejected, including ancestor symlinks.
func TrustedPath(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("trusted path must be absolute: %s", path)
	}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid != 0 || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("untrusted owner, permissions or symlink: %s", p)
		}
		if st.Mode().Perm()&0o022 != 0 && !isDebianStaffLocalDir(p, st, sys.Uid, sys.Gid) {
			return fmt.Errorf("untrusted owner, permissions or symlink: %s", p)
		}
		if p == "/" {
			return nil
		}
	}
}
