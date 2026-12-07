//go:build !linux

package hostcmd

import (
	"errors"
	"io"
)

func authorizePluginJob([]string, io.Writer) error {
	return errors.New("plugin task approval requires a root Linux systemd Agent")
}

func setupPluginSandbox([]string, io.Writer) error {
	return errors.New("plugin sandbox setup requires a root Linux systemd Agent")
}

func authorizeSandboxEgress([]string, io.Writer) error {
	return errors.New("sandbox egress authorization requires a root Linux systemd Agent")
}

func denySandboxEgress([]string, io.Writer) error {
	return errors.New("sandbox egress policy requires a root Linux systemd Agent")
}

func syncIPQAExport([]string, io.Writer) error {
	return errors.New("IPQA export requires a root Linux systemd Agent")
}

func installMediaUnlock([]string, io.Writer) error {
	return errors.New("MediaUnlockTest installation requires a root Linux systemd Agent")
}

func preparePlugin([]string, io.Writer) error {
	return errors.New("plugin preparation requires a root Linux systemd Agent")
}
