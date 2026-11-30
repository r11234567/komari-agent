package hostcmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/internal/qgaaudit"
	qgaunits "github.com/komari-monitor/komari-agent/packaging/qga"
)

var qgaUnits = []string{"komari-system-helper.socket", "komari-system-helper.service"}

const qgaUnitDir = "/etc/systemd/system/"

func qgaUnitState(unit string) (map[string]string, error) {
	raw, err := systemctl("show", "--property=LoadState,UnitFileState,ActiveState,FragmentPath,DropInPaths", unit)
	if err != nil {
		return nil, err
	}
	props := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			props[k] = v
		}
	}
	return props, nil
}

func reviewQGAUnit(unit string, state map[string]string, fileExists bool) error {
	if state["ActiveState"] == "inactive" && state["DropInPaths"] == "" {
		if !fileExists && state["LoadState"] == "not-found" && state["FragmentPath"] == "" {
			return nil
		}
		if fileExists && state["LoadState"] == "loaded" && state["FragmentPath"] == qgaUnitDir+unit && (state["UnitFileState"] == "disabled" || state["UnitFileState"] == "static") {
			return nil
		}
	}
	return fmt.Errorf("existing %s is active, enabled or customized; review it locally before granting QGA consent", unit)
}

// Only install into a clean slot or reuse stopped, unmodified units left by a
// local revocation. Never take ownership of an existing installation or drop-in.
func installQGATransaction(m *hostops.Manifest, t *hostops.Trust, j *hostJournal) error {
	if _, err := os.Lstat(qgaaudit.ConsentPath); !errors.Is(err, os.ErrNotExist) {
		return errors.New("QGA consent already exists or cannot be inspected")
	}
	for _, unit := range qgaUnits {
		path := qgaUnitDir + unit
		_, err := os.Lstat(path)
		exists := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if exists {
			if err := hostops.TrustedPath(path); err != nil {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			want, err := qgaunits.Units.ReadFile(unit)
			if err != nil {
				return err
			}
			want = bytes.ReplaceAll(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), []byte("/usr/local/bin/komari-host"), []byte(m.HostTool))
			if !bytes.Equal(raw, want) {
				return fmt.Errorf("existing %s differs; review locally", unit)
			}
		}
		state, err := qgaUnitState(unit)
		if err != nil {
			return err
		}
		if err := reviewQGAUnit(unit, state, exists); err != nil {
			return err
		}
	}
	for _, path := range []string{qgaUnitDir + qgaUnits[0], qgaUnitDir + qgaUnits[1], qgaaudit.ConsentPath} {
		if err := j.backup(path); err != nil {
			return err
		}
	}
	j.QGAInstalling = true
	if err := j.save(); err != nil {
		return err
	}
	return configureQGA(m, t, false, io.Discard)
}

func stopInstalledQGA(m *hostops.Manifest, t *hostops.Trust) error {
	if _, err := os.Lstat(qgaaudit.ConsentPath); err == nil {
		if !qgaaudit.Consented(m.ServiceName, t.AgentID) {
			return errors.New("QGA consent ownership changed; refusing to restore over another node")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, unit := range qgaUnits {
		state, err := qgaUnitState(unit)
		if err != nil {
			return err
		}
		if state["LoadState"] == "not-found" {
			continue
		}
		if state["FragmentPath"] != qgaUnitDir+unit || state["DropInPaths"] != "" {
			return fmt.Errorf("unexpected %s during restoration", unit)
		}
		if state["ActiveState"] != "inactive" {
			if _, err := systemctl("stop", unit); err != nil {
				return err
			}
		}
		if state["UnitFileState"] == "enabled" {
			if _, err := systemctl("disable", unit); err != nil {
				return err
			}
		}
	}
	return nil
}
