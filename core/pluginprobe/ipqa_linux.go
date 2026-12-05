package pluginprobe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func runIPQA(ctx context.Context, m *hostops.Manifest) (proto.Message, error) {
	path := filepath.Join(hostops.Registry, m.ServiceName+".ipqa-snapshot.json")
	data, err := readIPQASnapshot(path)
	if err != nil {
		return nil, err
	}
	output, err := runSandbox(ctx, m, IPQAProbeCommand, nil, bytes.NewReader(data), pluginjob.MaxSnapshotBytes)
	if err != nil {
		return nil, err
	}
	if !pluginjob.ValidIPQASnapshot(output.buffer.Bytes()) {
		return nil, errors.New("invalid sandbox IPQA snapshot")
	}
	return &pluginjobv1.IpqaReadSnapshotResult{ObservedAt: timestamppb.Now(), SnapshotJson: output.buffer.String()}, nil
}

func probeIPQA(out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, pluginjob.MaxSnapshotBytes+1))
	if err != nil || !pluginjob.ValidIPQASnapshot(raw) {
		return errors.New("invalid IPQA snapshot input")
	}
	_, err = out.Write(raw)
	return err
}

func readIPQASnapshot(path string) ([]byte, error) {
	if err := hostops.TrustedPath(path); err != nil {
		return nil, errors.New("trusted IPQA snapshot is unavailable")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("could not open the trusted IPQA snapshot")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 || stat.Size > pluginjob.MaxSnapshotBytes {
		return nil, errors.New("IPQA snapshot must be a root-owned 0600 regular file within the size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, pluginjob.MaxSnapshotBytes+1))
	if err != nil || len(data) > pluginjob.MaxSnapshotBytes {
		return nil, errors.New("could not read the bounded IPQA snapshot")
	}
	return data, nil
}
