package hostcmd

import (
	"connectrpc.com/connect"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/diagnostics"
	"github.com/r11234567/komari-proto/signatures"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"io"
	"os"
	"strings"
	"time"
)

const chunkSize = 128 << 10

// File selection and authentication are local CLI operations, never remote RPC arguments.
func importEvidence(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("import-evidence", flag.ContinueOnError)
	fs.SetOutput(out)
	path := fs.String("file", "", "existing local regular evidence file")
	manifest := fs.String("manifest", "", "trusted service manifest")
	pub := fs.String("recipient-public-key", "", "verified panel recipient key (base64)")
	receipt := fs.String("receipt-public-key", "", "verified panel receipt verification key (base64)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *path == "" || *manifest == "" {
		return errors.New("--file and --manifest required")
	}
	if os.Geteuid() != 0 {
		return errors.New("run with sudo from a direct SSH terminal")
	}
	if _, e := authenticate(true); e != nil {
		return e
	}
	key, e := base64.StdEncoding.DecodeString(*pub)
	if e != nil || len(key) != diagnostics.PostQuantumPublicKeySize {
		return diagnostics.ErrKey
	}
	verify, e := base64.StdEncoding.DecodeString(*receipt)
	if e != nil || signatures.PublicAlgorithm(verify) != signatures.MLDSA65 {
		return diagnostics.ErrReceipt
	}
	m, e := hostops.ReadManifest(*manifest)
	if e != nil {
		return e
	}
	if m.Version != hostops.ManifestVersion {
		return errors.New("protected version 2 manifest required")
	}
	t, e := hostops.ReadTrust(m)
	if e != nil {
		return e
	}
	p, e := newPanel(m, t)
	if e != nil {
		return e
	}
	if p.identity.Algorithm() != signatures.MLDSA65 {
		return errors.New("evidence import requires a post-quantum Agent enrollment")
	}
	node, e := uuid.Parse(t.AgentID)
	if e != nil {
		return e
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, *path, &unix.OpenHow{Flags: unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_RDONLY, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "evidence")
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 32<<20 {
		return errors.New("select a nonempty regular file up to 32 MiB")
	}
	stream := uuid.New()
	fmt.Fprintf(out, "Import %s: %d bytes (incomplete until manifest receipt)\n", stream, info.Size())
	sender := connect.NewClient[wrapperspb.BytesValue, wrapperspb.BytesValue](p.client, strings.TrimRight(t.Endpoint, "/")+"/komari.diag.v1.SealedRecordService/Submit", connect.WithReadMaxBytes(diagnostics.MaxReceiptSize))
	seq := uint64(0)
	send := func(payload []byte) error {
		seq++
		sealed, e := diagnostics.SealV2(key, diagnostics.Header{Node: node, Stream: stream, Sequence: seq}, payload)
		if e != nil {
			return e
		}
		var last error
		for try := 0; try < 2; try++ {
			ctx, end := context.WithTimeout(context.Background(), 15*time.Second)
			res, e := sender.CallUnary(ctx, auth(p, wrapperspb.Bytes(sealed)))
			end()
			if e != nil {
				last = e
				continue
			}
			var r diagnostics.Receipt
			if json.Unmarshal(res.Msg.Value, &r) != nil || r.Verify(verify, sealed) != nil {
				return diagnostics.ErrReceipt
			}
			return nil
		}
		return last
	}
	buf := make([]byte, chunkSize+1)
	defer clear(buf)
	h := sha256.New()
	left := info.Size()
	for left > 0 {
		n := min(left, int64(chunkSize))
		if _, e := io.ReadFull(f, buf[1:n+1]); e != nil {
			return e
		}
		h.Write(buf[1 : n+1])
		if e := send(buf[:n+1]); e != nil {
			return e
		}
		left -= n
	}
	end, e := f.Stat()
	if e != nil || end.Size() != info.Size() || !end.ModTime().Equal(info.ModTime()) {
		return errors.New("file changed during import; manifest withheld")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	summary, _ := json.Marshal(map[string]any{"format": "komari.local-evidence.v1", "chunks": seq, "bytes": info.Size(), "sha256": sum})
	if e := send(append([]byte{1}, summary...)); e != nil {
		return e
	}
	fmt.Fprintf(out, "Panel signed manifest: stream=%s records=%d sha256=%s\n", stream, seq, sum)
	return nil
}
