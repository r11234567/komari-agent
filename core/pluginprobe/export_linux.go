package pluginprobe

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
)

func OpenProbeExport(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) == "/" {
		return nil, os.ErrInvalid
	}
	if os.Geteuid() == 0 {
		if err := hostops.TrustedPath(directory); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat2(int(dir.Fd()), ".", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		root.Close()
		return nil, err
	}
	unix.Close(fd)
	return root, nil
}

func ReadProbeExport(directory, name string) *pluginjobv1.ExportReadResult {
	unavailable := &pluginjobv1.ExportReadResult{Error: "unavailable"}
	root, err := OpenProbeExport(directory)
	if err != nil {
		return unavailable
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return unavailable
	}
	defer dir.Close()
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return unavailable
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 {
		return unavailable
	}
	file, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return unavailable
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, pluginjob.MaxExportReadBytes+1))
	if err != nil {
		return unavailable
	}
	return &pluginjobv1.ExportReadResult{
		Contents:  data[:min(len(data), pluginjob.MaxExportReadBytes)],
		Truncated: len(data) > pluginjob.MaxExportReadBytes,
	}
}
