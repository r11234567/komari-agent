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
	"github.com/cilium/ebpf/btf"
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
	if err := validateDropTracepoint(); err != nil {
		return nil, err
	}
	col, err := attachDropProgram(spec, index, offset, uint32(ns.Ino), false)
	if err == nil {
		return col, nil
	}
	fallback, rawErr := attachDropProgram(spec, index, offset, uint32(ns.Ino), true)
	if rawErr == nil {
		return fallback, nil
	}
	return nil, errors.Join(err, rawErr)
}

// Raw tracepoints have no argument type checks. Only use the known layout.
func validateDropTracepoint() error {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("firewall drop kernel BTF: %w", err)
	}
	var trace *btf.Typedef
	if err := kernel.TypeByName("btf_trace_kfree_skb", &trace); err != nil {
		return err
	}
	ptr, ok := trace.Type.(*btf.Pointer)
	if !ok {
		return fmt.Errorf("unsupported kfree_skb trace layout")
	}
	proto, ok := ptr.Target.(*btf.FuncProto)
	if !ok || len(proto.Params) < 4 {
		return fmt.Errorf("unsupported kfree_skb trace arguments")
	}
	skb, ok := btf.UnderlyingType(proto.Params[1].Type).(*btf.Pointer)
	if !ok || btf.UnderlyingType(skb.Target).TypeName() != "sk_buff" ||
		btf.UnderlyingType(proto.Params[3].Type).TypeName() != "skb_drop_reason" {
		return fmt.Errorf("unsupported kfree_skb skb/drop reason arguments")
	}
	return nil
}

func attachDropProgram(spec *ebpf.CollectionSpec, index int, offset int64, ns uint32, raw bool) (*dropCollector, error) {
	selected := spec.Copy()
	name := "firewall_drop"
	if raw {
		name = "firewall_drop_raw"
		delete(selected.Programs, "firewall_drop")
	} else {
		delete(selected.Programs, "firewall_drop_raw")
	}
	col, err := ebpf.NewCollection(selected)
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
	}{uint64(offset), uint32(index), ns}); err != nil {
		col.Close()
		return nil, err
	}
	var l link.Link
	if raw {
		l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: "kfree_skb", Program: col.Programs[name]})
	} else {
		l, err = link.AttachTracing(link.TracingOptions{Program: col.Programs[name]})
	}
	if err != nil {
		col.Close()
		return nil, fmt.Errorf("attach %s: %w", name, err)
	}
	return &dropCollector{col, l}, nil
}

func (d *dropCollector) Close() { _ = d.tracepoint.Close(); d.collection.Close() }

func (d *dropCollector) read(stamp time.Time) (uint64, error) {
	bucket := uint64(stamp.UnixNano() / int64(captureSlice))
	var rows []struct{ Bucket, Bytes uint64 }
	if err := d.collection.Maps["dropped_bytes"].Lookup(uint32(bucket%32), &rows); err != nil {
		return 0, err
	}
	var total uint64
	for _, item := range rows {
		if item.Bucket == bucket {
			total += item.Bytes
		}
	}
	return total, nil
}
