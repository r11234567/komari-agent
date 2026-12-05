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
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *manifest == "" {
		return errors.New("provide --manifest from a direct SSH session")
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
	_, err = fmt.Fprintf(out, "MediaUnlockTest %s %s for %s. Configure destinations and authorize mediaUnlock.probe before running it.\n",
		pluginprobe.MediaUnlockRelease, status, m.ServiceName)
	return err
}
