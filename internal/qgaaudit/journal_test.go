package qgaaudit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJournalIsMetadataOnly(t *testing.T) {
	r := map[string]string{"_SYSTEMD_UNIT": "qemu-guest-agent.service", "_COMM": "qemu-ga", "__CURSOR": "a=1", "_BOOT_ID": "98aff39cd04a47bb9c01279a862cbd71", "__REALTIME_TIMESTAMP": "1000000"}
	for msg, want := range map[string]string{
		"guest-ping called": "",
		"info: guest-exec-status called, pid: 234567890":                 "exec_status_requested",
		"guest-exec called: \"private-token\"":                           "exec_requested",
		"info: guest-file-open called, filepath: private-token, mode: r": "file_open_requested",
		"untrusted: guest-exec called: hi":                               "",
	} {
		r["MESSAGE"] = msg
		b, _ := json.Marshal(r)
		e, ok := Decode(b)
		if ok != (want != "") || e.Operation != want {
			t.Fatal(e, ok)
		}
		out, _ := json.Marshal(e)
		if strings.Contains(string(out), "private-token") || strings.Contains(string(out), "234567890") {
			t.Fatal("payload leaked")
		}
	}
	r["_COMM"] = "other"
	r["MESSAGE"] = "guest-exec called: fake"
	b, _ := json.Marshal(r)
	if _, ok := Decode(b); ok {
		t.Fatal("accepted wrong source")
	}
}

func TestBinaryAndUnavailableJournalMessage(t *testing.T) {
	r := map[string]any{"_SYSTEMD_UNIT": "qemu-guest-agent.service", "_COMM": "qemu-ga", "__CURSOR": "c", "_BOOT_ID": "98aff39cd04a47bb9c01279a862cbd71", "__REALTIME_TIMESTAMP": "1000000"}
	var binary []int
	for _, b := range []byte("guest-exec called: private") {
		binary = append(binary, int(b))
	}
	binary = append(binary, 7)
	for _, tc := range []struct {
		message any
		want    string
	}{{binary, "exec_requested"}, {nil, "coverage_limited"}, {[]int{256}, "coverage_limited"}, {"guest-ping called", ""}} {
		r["MESSAGE"] = tc.message
		b, _ := json.Marshal(r)
		ev, _ := Decode(b)
		if ev.Operation != tc.want {
			t.Fatal(ev, tc.want)
		}
	}
}
