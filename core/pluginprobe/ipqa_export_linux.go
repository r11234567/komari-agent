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

type IPQAExportResult struct {
	Archives int
	Skipped  int
}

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
func SyncIPQAExport(m *hostops.Manifest, source string, warn func(string, error)) (IPQAExportResult, error) {
	if err := hostops.TrustedPath(hostops.Registry); err != nil {
		return IPQAExportResult{}, err
	}
	source, err := ResolveIPQAExportSource(source)
	if err != nil {
		return IPQAExportResult{}, fmt.Errorf("resolve configured IPQA source directory: %w", err)
	}
	return syncIPQAExportDirectory(source, ipqaArchiveDir(m), warn)
}

// A privileged timer may use aliases controlled by the host administrator.
// Never follow one in a directory a local user can redirect between runs.
func ResolveIPQAExportSource(source string) (string, error) {
	if !filepath.IsAbs(source) {
		return "", errors.New("the IPQA source must be an absolute path")
	}
	for range 40 {
		path := "/"
		parts := strings.Split(strings.TrimPrefix(source, "/"), "/")
		followed := false
		for i, part := range parts {
			path = filepath.Join(path, part)
			info, err := os.Lstat(path)
			if err != nil {
				return "", err
			}
			if info.Mode()&os.ModeSymlink == 0 {
				continue
			}
			if err := hostops.TrustedPath(filepath.Dir(path)); err != nil {
				return "", errors.New("use the real IPQA source path for an alias in a directory not controlled by root")
			}
			target, err := os.Readlink(path)
			if err != nil {
				return "", err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(path), target)
			}
			source = filepath.Join(append([]string{target}, parts[i+1:]...)...)
			followed = true
			break
		}
		if !followed {
			if source == "/" {
				return "", errors.New("the IPQA source cannot be the filesystem root")
			}
			return source, nil
		}
	}
	return "", unix.ELOOP
}

func syncIPQAExportDirectory(source, target string, warn func(string, error)) (IPQAExportResult, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, source, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		if errors.Is(err, unix.ENOSYS) {
			return IPQAExportResult{}, fmt.Errorf("IPQA export requires openat2 support (Linux 5.6 or a backport): %w", err)
		}
		return IPQAExportResult{}, fmt.Errorf("open IPQA source directory: %w", err)
	}
	dir := os.NewFile(uintptr(fd), source)
	defer dir.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return IPQAExportResult{}, err
	}
	input := ipqaExportSource{dir: dir, uid: stat.Uid}
	if _, err := os.Lstat(target); err == nil {
		current, err := openIPQAArchiveDir(target)
		if err != nil {
			return IPQAExportResult{}, err
		}
		current.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return IPQAExportResult{}, err
	}
	parent := filepath.Dir(target)
	staging, err := os.MkdirTemp(parent, ".ipqa-export-")
	if err != nil {
		return IPQAExportResult{}, err
	}
	defer os.RemoveAll(staging)
	result, err := input.populate(staging, warn)
	if err != nil {
		return IPQAExportResult{}, err
	}
	flags := uint(unix.RENAME_EXCHANGE)
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		flags = unix.RENAME_NOREPLACE
	} else if err != nil {
		return IPQAExportResult{}, err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, target, flags); err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
			return IPQAExportResult{}, fmt.Errorf("IPQA export requires atomic directory publication (renameat2) on the target filesystem: %w", err)
		}
		return IPQAExportResult{}, fmt.Errorf("publish IPQA export: %w", err)
	}
	return result, statelock.SyncDirectory(parent)
}

func (source ipqaExportSource) populate(staging string, warn func(string, error)) (IPQAExportResult, error) {
	var result IPQAExportResult
	log, _, err := source.read(source.dir, "alerts.log", maxIPQALogBytes, true)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("read IPQA alerts: %w", err)
	}
	if err == nil {
		if err := hostops.AtomicWrite(filepath.Join(staging, "alerts.log"), log, 0600); err != nil {
			return result, err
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
			return result, err
		}
		defer directory.Close()
		names, err := directory.Readdirnames(maxIPQASourceEntries + 1)
		if err != nil && !errors.Is(err, io.EOF) {
			return result, err
		}
		if len(names) > maxIPQASourceEntries {
			return result, fmt.Errorf("IPQA %s contains over %d source entries", name, maxIPQASourceEntries)
		}
		if err := os.Mkdir(filepath.Join(staging, name), 0700); err != nil {
			return result, err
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
	for _, entry := range archives {
		if result.Archives == pluginjob.MaxIPQAArchiveFiles {
			break
		}
		data, stat, err := source.read(entry.dir, entry.name, pluginjob.MaxSnapshotBytes, false)
		if err == nil && !pluginjob.ValidIPQASnapshot(data) {
			err = errors.New("invalid archive data")
		}
		if err != nil {
			result.Skipped++
			if warn != nil && result.Skipped <= 8 {
				warn(filepath.Join(entry.dir.Name(), entry.name), err)
			}
			continue
		}
		target := filepath.Join(staging, entry.dir.Name(), entry.name)
		if err := hostops.AtomicWrite(target, data, 0600); err != nil {
			return result, err
		}
		if err := unix.UtimesNano(target, []unix.Timespec{stat.Mtim, stat.Mtim}); err != nil {
			return result, err
		}
		result.Archives++
	}
	return result, statelock.SyncDirectory(staging)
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
