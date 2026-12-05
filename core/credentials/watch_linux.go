//go:build linux

package credentials

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// WatchChanges observes the directory because credentials are atomically
// renamed. Events are hints only: consumers must securely reload and validate.
// No periodic network request or per-file polling is performed on Linux.
func WatchChanges(ctx context.Context, path string) (<-chan struct{}, error) {
	return WatchLocalFiles(ctx, path)
}

// WatchLocalFiles observes names in their parent directories, so one watch
// handles both in-place updates and atomic replacement of protected metadata.
func WatchLocalFiles(ctx context.Context, paths ...string) (<-chan struct{}, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "credential-inotify")
	mask := uint32(unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF)
	names := make(map[int32]map[string]bool)
	for _, path := range paths {
		watch, err := unix.InotifyAddWatch(fd, filepath.Dir(path), mask)
		if err != nil {
			file.Close()
			return nil, err
		}
		if names[int32(watch)] == nil {
			names[int32(watch)] = make(map[string]bool)
		}
		names[int32(watch)][filepath.Base(path)] = true
	}
	changes := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			file.Close()
		case <-done:
		}
	}()
	go func() {
		defer close(done)
		defer close(changes)
		defer file.Close()
		buffer := make([]byte, 16384)
		for {
			// os.File integrates the nonblocking descriptor with Go's poller.
			n, err := file.Read(buffer)
			if err != nil {
				return
			}
			relevant, invalidated := false, false
			for offset := 0; offset+16 <= n; {
				watch := int32(binary.NativeEndian.Uint32(buffer[offset : offset+4]))
				mask := binary.NativeEndian.Uint32(buffer[offset+4 : offset+8])
				if mask&(unix.IN_IGNORED|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0 {
					relevant = true
					invalidated = true
				}
				size := int(binary.NativeEndian.Uint32(buffer[offset+12 : offset+16]))
				if offset+16+size > n {
					relevant = true
					break
				}
				name := strings.TrimRight(string(buffer[offset+16:offset+16+size]), "\x00")
				if names[watch][name] || mask&(unix.IN_Q_OVERFLOW|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0 || name == "" && mask&unix.IN_ATTRIB != 0 {
					relevant = true
				}
				offset += 16 + size
			}
			if relevant {
				select {
				case changes <- struct{}{}:
				default:
				}
			}
			if invalidated {
				return
			}
		}
	}()
	return changes, nil
}
