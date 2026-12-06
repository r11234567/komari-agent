package hostcmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
)

func syncIPQAExport(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("sync-ipqa-export", flag.ContinueOnError)
	flags.SetOutput(out)
	manifest := flags.String("manifest", "", "protected systemd manifest")
	source := flags.String("source", "", "absolute path to the IPQA data directory")
	timer := flags.String("timer", "", "install, status or remove the five-minute export timer")
	if err := flags.Parse(args); err != nil {
		return err
	}
	validSource := filepath.IsAbs(*source) && filepath.Clean(*source) == *source && *source != "/"
	if flags.NArg() != 0 || *manifest == "" ||
		(strings.ContainsAny(*manifest+*source, "\r\n\x00")) ||
		((*timer == "" || *timer == "install") && !validSource) ||
		((*timer == "status" || *timer == "remove") && *source != "") ||
		(*timer != "" && *timer != "install" && *timer != "status" && *timer != "remove") {
		return errors.New("provide --manifest and an absolute --source for sync or --timer install, or use --timer status|remove")
	}
	if err := requireRoot(); err != nil {
		return err
	}
	m, err := hostops.ReadManifest(*manifest)
	if err != nil {
		return err
	}
	if _, err := pluginprobe.HostTrust(m); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	return applyIPQAExportSync(m, *source, *timer, out)
}

func applyIPQAExportSync(m *hostops.Manifest, source, timer string, out io.Writer) error {
	if timer != "" {
		if err := configureIPQAExportTimer(m, source, timer, out); err != nil {
			return err
		}
		if timer != "install" {
			return nil
		}
	}
	result, err := pluginprobe.SyncIPQAExport(m, source, func(name string, cause error) {
		fmt.Fprintf(out, "Skipped IPQA archive %q: %v\n", name, cause)
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "IPQA export synced for %s (%d archives, %d skipped).\n", m.ServiceName, result.Archives, result.Skipped)
	return err
}

const ipqaTimerMarker = "# Managed by komari-host sync-ipqa-export\n"

func configureIPQAExportTimer(m *hostops.Manifest, source, action string, out io.Writer) error {
	const directory = "/etc/systemd/system"
	if err := hostops.TrustedPath(directory); err != nil {
		return err
	}
	name := "komari-ipqa-" + m.ServiceName
	service, timer := name+".service", name+".timer"
	servicePath, timerPath := filepath.Join(directory, service), filepath.Join(directory, timer)
	existingService, err := managedIPQAUnit(servicePath)
	if err != nil {
		return err
	}
	existingTimer, err := managedIPQAUnit(timerPath)
	if err != nil {
		return err
	}
	switch action {
	case "status":
		if existingTimer == "" {
			_, err := fmt.Fprintln(out, "IPQA export timer is not installed.")
			return err
		}
		status, err := systemctl("show", timer, "--property=ActiveState,UnitFileState,NextElapseUSecRealtime")
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, status)
		return err
	case "remove":
		if existingTimer != "" {
			if _, err := systemctl("disable", "--now", timer); err != nil {
				return err
			}
		}
		if existingService != "" {
			if _, err := systemctl("stop", service); err != nil {
				return err
			}
		}
		if existingTimer != "" {
			if err := os.Remove(timerPath); err != nil {
				return err
			}
		}
		if existingService != "" {
			if err := os.Remove(servicePath); err != nil {
				return err
			}
		}
		_, err := systemctl("daemon-reload")
		return err
	}

	if !filepath.IsAbs(m.HostTool) || strings.ContainsAny(m.HostTool, "\r\n\x00") {
		return errors.New("invalid host tool path in the manifest")
	}
	if err := hostops.TrustedPath(m.HostTool); err != nil {
		return err
	}
	source, err = pluginprobe.ResolveIPQAExportSource(source)
	if err != nil {
		return err
	}
	if strings.ContainsAny(source, "\r\n\x00") {
		return errors.New("invalid resolved IPQA source for a systemd unit")
	}
	serviceText := ipqaTimerMarker + "[Unit]\nDescription=Komari IPQA archive export\n[Service]\nType=oneshot\nUMask=0077\nNoNewPrivileges=yes\nExecStart=" +
		unitQuote(m.HostTool) + " sync-ipqa-export --manifest " + unitQuote(m.ManifestPath) + " --source " + unitQuote(source) + "\n"
	timerText := ipqaTimerMarker + "[Unit]\nDescription=Refresh Komari IPQA archive export\n[Timer]\nOnCalendar=*:0/5\nPersistent=true\n[Install]\nWantedBy=timers.target\n"
	if (existingService != "" && existingService != serviceText) || (existingTimer != "" && existingTimer != timerText) {
		return errors.New("the IPQA timer already has different settings; remove it before changing the source")
	}
	if existingService == "" {
		if err := hostops.AtomicWriteOwned(servicePath, []byte(serviceText), 0644, 0, 0); err != nil {
			return err
		}
	}
	if existingTimer == "" {
		if err := hostops.AtomicWriteOwned(timerPath, []byte(timerText), 0644, 0, 0); err != nil {
			return err
		}
	}
	if _, err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if _, err := systemctl("enable", "--now", timer); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "IPQA export timer enabled for %s. Use --timer status to check the next run.\n", m.ServiceName)
	return err
}

func managedIPQAUnit(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := hostops.TrustedPath(path); err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 16<<10 {
		return "", fmt.Errorf("refusing to change unexpected systemd unit %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(string(data), ipqaTimerMarker) {
		return "", fmt.Errorf("refusing to change a systemd unit not managed by komari-host: %s", path)
	}
	return string(data), nil
}
