//go:build linux || darwin || freebsd

package hostops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsDebianStaffLocalDirAllowsOnlyScopedRootStaffDirs(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sample")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(sub)
	if err != nil {
		t.Fatal(err)
	}
	if isDebianStaffLocalDir("/etc/komari", info, 0, 0) {
		t.Fatal("non-/usr/local directory must not be allowed as staff writable")
	}
	if isDebianStaffLocalDir("/usr/local", info, 1000, 0) {
		t.Fatal("non-root owner must not be allowed")
	}
}
