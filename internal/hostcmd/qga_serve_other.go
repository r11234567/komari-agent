//go:build !linux

package hostcmd

import (
	"errors"
	"io"
)

func importEvidence([]string, io.Writer) error {
	return errors.New("local import requires a Linux administrator terminal")
}
func setupQGA([]string, io.Writer) error { return qgaServe() }
func qgaServe() error                    { return errors.New("QGA operation audit requires Linux systemd") }
