package qgaaudit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"io"
	"net"
	"os"
	"os/exec"
	"time"
)

func Serve(ctx context.Context) error {
	if os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("start via komari-system-helper.socket")
	}
	f := os.NewFile(3, "activation")
	if f == nil {
		return errors.New("missing socket")
	}
	l, e := net.FileListener(f)
	f.Close()
	if e != nil {
		return e
	}
	defer l.Close()
	if _, ok := l.(*net.UnixListener); !ok {
		return errors.New("local socket required")
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for ctx.Err() == nil {
		c, e := l.Accept()
		if e != nil {
			return e
		}
		e = follow(ctx, c)
		c.Close()
		if e != nil && ctx.Err() == nil {
			return e
		}
	}
	return ctx.Err()
}
func follow(parent context.Context, c net.Conn) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// The client never sends any instructions. EOF cancels the journal reader.
	go func() { var b [1]byte; c.Read(b[:]); cancel() }()
	openedAt := time.Now()
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--no-pager", "--no-tail", "--follow", "--since=-5min", "--output=json", "--output-fields=MESSAGE,_SYSTEMD_UNIT,_COMM,_BOOT_ID", "_SYSTEMD_UNIT=qemu-guest-agent.service", "_COMM=qemu-ga")
	out, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return e
	}
	defer func() { cancel(); cmd.Wait() }()
	// ReadLine discards, rather than retaining, oversized journal entries.
	r := bufio.NewReaderSize(out, 64<<10)
	enc := json.NewEncoder(c)
	var health healthRateLimit
	for {
		line, more, err := r.ReadLine()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if err == io.EOF {
				return errors.New("journal reader stopped")
			}
			return err
		}
		var event Event
		var ok bool
		if more {
			for more && err == nil {
				_, more, err = r.ReadLine()
			}
			event, ok = Event{uuid.NewString(), "coverage_limited", time.Now().UTC()}, true
		} else {
			event, ok = Decode(line)
		}
		if ok && event.Operation == "coverage_limited" && !health.allow(openedAt, event.At, time.Now()) {
			continue
		}
		if ok {
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := enc.Encode(event); err != nil {
				return nil
			}
		}
	}
}

type healthRateLimit struct{ lastReplay, lastLive time.Time }

func (h *healthRateLimit) allow(openedAt, observedAt, now time.Time) bool {
	last := &h.lastLive
	if observedAt.Before(openedAt) {
		last = &h.lastReplay
	}
	if now.Sub(*last) < 15*time.Minute {
		return false
	}
	*last = now
	return true
}
