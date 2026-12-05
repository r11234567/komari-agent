package pluginprobe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/statelock"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
)

const maxIPQASourceEntries = 4096

type ipqaExportSource struct {
	dir *os.File
	uid uint32
}

type ipqaSourceArchive struct {
	dir  *os.File
	name string
}

// SyncIPQAExport stages a bounded, root-owned snapshot and publishes it in one
// rename. The local CLI checks host trust and serializes concurrent updates.
func SyncIPQAExport(m *hostops.Manifest, source string) (int, error) {
	if err := hostops.TrustedPath(hostops.Registry); err != nil {
		return 0, err
	}
	return syncIPQAExportDirectory(source, ipqaArchiveDir(m))
}

func syncIPQAExportDirectory(source, target string) (int, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, source, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return 0, fmt.Errorf("open IPQA source directory: %w", err)
	}
	dir := os.NewFile(uintptr(fd), source)
	defer dir.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return 0, err
	}
	input := ipqaExportSource{dir: dir, uid: stat.Uid}
	if _, err := os.Lstat(target); err == nil {
		current, err := openIPQAArchiveDir(target)
		if err != nil {
			return 0, err
		}
		current.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	parent := filepath.Dir(target)
	staging, err := os.MkdirTemp(parent, ".ipqa-export-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(staging)
	count, err := input.populate(staging)
	if err != nil {
		return 0, err
	}
	flags := uint(unix.RENAME_EXCHANGE)
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		flags = unix.RENAME_NOREPLACE
	} else if err != nil {
		return 0, err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, target, flags); err != nil {
		return 0, fmt.Errorf("publish IPQA export: %w", err)
	}
	return count, statelock.SyncDirectory(parent)
}

func (source ipqaExportSource) populate(staging string) (int, error) {
	log, _, err := source.read(source.dir, "alerts.log", maxIPQALogBytes, true)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("read IPQA alerts: %w", err)
	}
	if err == nil {
		if err := hostops.AtomicWrite(filepath.Join(staging, "alerts.log"), log, 0600); err != nil {
			return 0, err
		}
	}
	var archives []ipqaSourceArchive
	for _, family := range []uint32{4, 6} {
		name := fmt.Sprintf("v%d", family)
		directory, err := source.open(source.dir, name, unix.O_DIRECTORY)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		defer directory.Close()
		names, err := directory.Readdirnames(maxIPQASourceEntries + 1)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if len(names) > maxIPQASourceEntries {
			return 0, fmt.Errorf("IPQA %s contains over %d source entries", name, maxIPQASourceEntries)
		}
		if err := os.Mkdir(filepath.Join(staging, name), 0700); err != nil {
			return 0, err
		}
		for _, name := range names {
			if pluginjob.ValidIPQAArchiveKey(&pluginjobv1.IpqaArchiveKey{IpFamily: family, Name: name}) {
				archives = append(archives, ipqaSourceArchive{dir: directory, name: name})
			}
		}
	}
	slices.SortFunc(archives, func(a, b ipqaSourceArchive) int {
		if a.name != b.name {
			return strings.Compare(b.name, a.name)
		}
		return strings.Compare(a.dir.Name(), b.dir.Name())
	})
	count := 0
	for _, entry := range archives {
		if count == pluginjob.MaxIPQAArchiveFiles {
			break
		}
		data, stat, err := source.read(entry.dir, entry.name, pluginjob.MaxSnapshotBytes, false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("read IPQA archive %s: %w", entry.name, err)
		}
		if !pluginjob.ValidIPQASnapshot(data) {
			return 0, fmt.Errorf("invalid IPQA archive %s", entry.name)
		}
		target := filepath.Join(staging, entry.dir.Name(), entry.name)
		if err := hostops.AtomicWrite(target, data, 0600); err != nil {
			return 0, err
		}
		if err := unix.UtimesNano(target, []unix.Timespec{stat.Mtim, stat.Mtim}); err != nil {
			return 0, err
		}
		count++
	}
	return count, statelock.SyncDirectory(staging)
}

func (source ipqaExportSource) open(dir *os.File, name string, flags uint64) (*os.File, error) {
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (source ipqaExportSource) read(dir *os.File, name string, limit int, tail bool) ([]byte, unix.Stat_t, error) {
	var stat unix.Stat_t
	handle, err := source.open(dir, name, unix.O_PATH)
	if err != nil {
		return nil, stat, err
	}
	defer handle.Close()
	if err := unix.Fstat(int(handle.Fd()), &stat); err != nil {
		return nil, stat, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != source.uid || stat.Nlink != 1 || stat.Size < 0 {
		return nil, stat, errors.New("expected a regular source file owned by the IPQA data directory owner")
	}
	start := int64(0)
	if stat.Size > int64(limit) {
		if !tail {
			return nil, stat, errors.New("source archive exceeds the size limit")
		}
		start = stat.Size - int64(limit)
	}
	// Open the already checked inode. A FIFO or device never reaches this step.
	file, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", handle.Fd()))
	if err != nil {
		return nil, stat, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.NewSectionReader(file, start, stat.Size-start))
	if err != nil {
		return nil, stat, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return nil, stat, err
	}
	if after.Ctim != stat.Ctim || int64(len(data)) != stat.Size-start {
		return nil, stat, errors.New("source changed during export; retry after the IPQA write completes")
	}
	if start != 0 {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	return data, stat, nil
}
