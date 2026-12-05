package hostcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
)

func installMediaUnlock(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("install-media-unlock", flag.ContinueOnError)
	flags.SetOutput(out)
	manifest := flags.String("manifest", "", "protected systemd manifest")
	arm := flags.String("arm", "", "32-bit ARM release variant (5, 6 or 7)")
	preset := flags.String("preset", "", "initialize a missing destination policy with the ai preset")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *manifest == "" {
		return errors.New("provide --manifest from a direct SSH session")
	}
	if *preset != "" {
		hosts := pluginprobe.MediaUnlockPreset(*preset)
		if len(hosts) == 0 {
			return errors.New("supported MediaUnlockTest destination preset: ai")
		}
		if _, err := fmt.Fprintf(out, "Destination preset %s (only for a missing policy): %v\n", *preset, hosts); err != nil {
			return err
		}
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
	if _, err := authenticate(true); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	already, err := pluginprobe.InstallMediaUnlock(ctx, m, *arm, newReleaseClient())
	if err != nil {
		return err
	}
	status := "installed"
	if already {
		status = "already installed and verified"
	}
	if *preset != "" {
		created, err := pluginprobe.InitializeMediaUnlockPreset(m, *preset)
		if err != nil {
			return err
		}
		message := "Existing destination policy kept."
		if created {
			message = "Destination policy initialized."
		}
		if _, err := fmt.Fprintln(out, message); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "MediaUnlockTest %s %s for %s. Review destinations and authorize mediaUnlock.probe before running it.\n",
		pluginprobe.MediaUnlockRelease, status, m.ServiceName)
	return err
}
