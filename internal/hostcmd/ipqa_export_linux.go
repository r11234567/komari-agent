package hostcmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
)

func syncIPQAExport(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("sync-ipqa-export", flag.ContinueOnError)
	flags.SetOutput(out)
	manifest := flags.String("manifest", "", "protected systemd manifest")
	source := flags.String("source", "", "absolute path to the IPQA data directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *manifest == "" || !filepath.IsAbs(*source) || filepath.Clean(*source) != *source || *source == "/" {
		return errors.New("provide --manifest and an absolute --source path to the IPQA data directory")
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
	count, err := pluginprobe.SyncIPQAExport(m, *source)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "IPQA export synced for %s (%d archives).\n", m.ServiceName, count)
	return err
}
