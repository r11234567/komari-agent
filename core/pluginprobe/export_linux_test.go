//go:build linux

package pluginprobe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
)

func TestProbeExportReadsOnlyBoundedRegularFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("use a non-root test account or a trusted root-owned fixture directory")
	}
	root := t.TempDir()
	probe, err := OpenProbeExport(root)
	if err != nil {
		t.Skipf("openat2 unavailable on test host: %v", err)
	}
	probe.Close()
	path := filepath.Join(root, "payload")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", pluginjob.MaxExportReadBytes+1)), 0600); err != nil {
		t.Fatal(err)
	}
	value := ReadProbeExport(root, "payload")
	if value.Error != "" || !value.Truncated || len(value.Contents) != pluginjob.MaxExportReadBytes {
		t.Fatalf("unexpected bounded read: error=%s truncated=%v length=%d", value.Error, value.Truncated, len(value.Contents))
	}
	if err := os.Symlink(path, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(root, "hardlink")); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"../outside", "/etc/passwd", "alias", "pipe", "hardlink"} {
		if value := ReadProbeExport(root, file); value.Error != "unavailable" || len(value.Contents) != 0 {
			t.Errorf("accepted excluded path %q", file)
		}
	}
}
