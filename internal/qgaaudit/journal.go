// Package qgaaudit reduces trusted guest-agent journal entries to operation metadata.
package qgaaudit

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/google/uuid"
	"strconv"
	"strings"
	"time"
)

type Event struct {
	ID        string
	Operation string
	At        time.Time
}

func Decode(line []byte) (Event, bool) {
	var r struct {
		Unit      string `json:"_SYSTEMD_UNIT"`
		Comm      string `json:"_COMM"`
		Boot      string `json:"_BOOT_ID"`
		Cursor    string `json:"__CURSOR"`
		Timestamp string `json:"__REALTIME_TIMESTAMP"`
		Message   string `json:"MESSAGE"`
	}
	if json.Unmarshal(line, &r) != nil || r.Unit != "qemu-guest-agent.service" || r.Comm != "qemu-ga" || len(r.Cursor) == 0 || len(r.Cursor) > 512 {
		return Event{}, false
	}
	boot, err := uuid.Parse(r.Boot)
	if err != nil {
		return Event{}, false
	}
	us, err := strconv.ParseInt(r.Timestamp, 10, 64)
	if err != nil || us <= 0 {
		return Event{}, false
	}
	r.Message = strings.TrimPrefix(r.Message, "info: ")
	var op string
	switch {
	case strings.HasPrefix(r.Message, "guest-exec called: "):
		op = "exec_requested"
	case strings.HasPrefix(r.Message, "guest-file-open called, filepath: "):
		op = "file_open_requested"
	default:
		return Event{}, false
	}
	id := uuid.NewHash(sha256.New(), boot, []byte(r.Cursor), 8)
	return Event{id.String(), op, time.UnixMicro(us).UTC()}, true
}
