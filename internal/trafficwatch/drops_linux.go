package trafficwatch

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:embed ebpf/drops_bpfel.o
var dropsLittleEndian []byte

//go:embed ebpf/drops_bpfeb.o
var dropsBigEndian []byte

type dropCollector struct {
	collection *ebpf.Collection
	tracepoint link.Link
}

func startDropCollector(index int, offset int64) (*dropCollector, error) {
	var ns syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/net", &ns); err != nil {
		return nil, err
	}
	object := dropsLittleEndian
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		object = dropsBigEndian
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	col, err := ebpf.NewCollection(spec)
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			return nil, fmt.Errorf("firewall drop: %+v", verifier)
		}
		return nil, err
	}
	if err := col.Maps["drop_config"].Put(uint32(0), struct {
		Offset       uint64
		Index, NetNS uint32
	}{uint64(offset), uint32(index), uint32(ns.Ino)}); err != nil {
		col.Close()
		return nil, err
	}
	l, err := link.Tracepoint("skb", "kfree_skb", col.Programs["firewall_drop"], nil)
	if err != nil {
		col.Close()
		return nil, err
	}
	return &dropCollector{col, l}, nil
}

func (d *dropCollector) Close() { _ = d.tracepoint.Close(); d.collection.Close() }

func (d *dropCollector) read(stamp time.Time) uint64 {
	bucket := uint64(stamp.UnixNano() / int64(captureSlice))
	var rows []struct{ Bucket, Bytes uint64 }
	if err := d.collection.Maps["dropped_bytes"].Lookup(uint32(bucket%32), &rows); err != nil {
		return 0
	}
	var total uint64
	for _, item := range rows {
		if item.Bucket == bucket {
			total += item.Bytes
		}
	}
	return total
}
