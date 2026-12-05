//go:build !linux

package pluginprobe

import (
	"os"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

func OpenProbeExport(string) (*os.Root, error) { return nil, os.ErrInvalid }

func ReadProbeExport(string, string) *pluginjobv1.ExportReadResult {
	return &pluginjobv1.ExportReadResult{Error: "unavailable"}
}
