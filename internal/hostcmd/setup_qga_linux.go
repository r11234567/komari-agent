package hostcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/internal/qgaaudit"
	units "github.com/komari-monitor/komari-agent/packaging/qga"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

func setupQGA(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("setup-qga-audit", flag.ContinueOnError)
	fs.SetOutput(out)
	path := fs.String("manifest", "", "protected systemd manifest")
	revoke := fs.Bool("revoke", false, "withdraw local consent and stop the helper")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || *path == "" || os.Geteuid() != 0 {
		return errors.New("use sudo and provide --manifest from a direct SSH terminal")
	}
	m, e := hostops.ReadManifest(*path)
	if e != nil {
		return e
	}
	if m.Version != hostops.ManifestVersion || !hostops.ValidService(m.ServiceName) || m.InitSystem != "systemd" {
		return errors.New("protected Linux systemd installation required")
	}
	t, e := hostops.ReadTrust(m)
	if e != nil {
		return e
	}
	if _, e = authenticate(true); e != nil {
		return e
	}
	unlock, e := acquireHostLock()
	if e != nil {
		return e
	}
	defer unlock()
	// A pending transaction must not prevent the operator from withdrawing
	// consent. The installation rollback never restores a missing consent.
	if _, e = os.Lstat(filepath.Join(journalDir(m), "transaction.json")); !*revoke && !errors.Is(e, os.ErrNotExist) {
		return errors.New("resolve the pending host transaction before changing QGA consent")
	}
	return configureQGA(m, t, *revoke, out)
}

func configureQGA(m *hostops.Manifest, t *hostops.Trust, revoke bool, out io.Writer) error {
	var e error
	const dir = "/etc/systemd/system/"
	if !regexp.MustCompile(`^/([A-Za-z0-9_.-]+/)*komari-host$`).MatchString(m.HostTool) {
		return errors.New("unsupported host executable path")
	}
	for _, p := range []string{"/etc/komari", dir, "/usr/bin/systemctl", m.HostTool} {
		if e = hostops.TrustedPath(p); e != nil {
			return e
		}
	}
	ctl := func(args ...string) error {
		ctx, end := context.WithTimeout(context.Background(), 30*time.Second)
		defer end()
		cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		cmd.Stdout = out
		cmd.Stderr = out
		return cmd.Run()
	}
	if _, e = os.Lstat(qgaaudit.ConsentPath); e == nil && !qgaaudit.Consented(m.ServiceName, t.AgentID) {
		return errors.New("helper already belongs to another node or consent is invalid")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if revoke {
		if e = os.Remove(qgaaudit.ConsentPath); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		return errors.Join(ctl("disable", "--now", "komari-system-helper.socket"), ctl("stop", "komari-system-helper.service"))
	}
	upgraded := false
	for _, n := range []string{"komari-system-helper.socket", "komari-system-helper.service"} {
		b, e := units.Units.ReadFile(n)
		if e != nil {
			return e
		}
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		b = bytes.ReplaceAll(b, []byte("/usr/local/bin/komari-host"), []byte(m.HostTool))
		if prev, e := os.ReadFile(dir + n); e == nil {
			if e = hostops.TrustedPath(dir + n); e != nil {
				return e
			}
			if !bytes.Equal(prev, b) {
				old := bytes.Replace(b, []byte("Environment=GOMAXPROCS=2\nTasksMax=32"), []byte("TasksMax=12"), 1)
				if n != "komari-system-helper.service" || bytes.Equal(old, b) || !bytes.Equal(prev, old) {
					return fmt.Errorf("existing %s differs; review locally", n)
				}
				if e = hostops.AtomicWrite(dir+n, b, 0644); e != nil {
					return e
				}
				upgraded = true
			}
		} else if errors.Is(e, os.ErrNotExist) {
			if e = hostops.AtomicWrite(dir+n, b, 0644); e != nil {
				return e
			}
		} else {
			return e
		}
	}
	if e = ctl("daemon-reload"); e != nil {
		return e
	}
	if upgraded {
		if e = ctl("try-restart", "komari-system-helper.service"); e != nil {
			return e
		}
	}
	if e = ctl("enable", "--now", "komari-system-helper.socket"); e != nil {
		return e
	}
	b, e := json.Marshal(qgaaudit.Consent{Service: m.ServiceName, Node: t.AgentID})
	if e != nil {
		return e
	}
	return hostops.AtomicWrite(qgaaudit.ConsentPath, b, 0600)
}
