// Package qga embeds the reviewed systemd units in the locally installed host tool.
package qga

import "embed"

//go:embed komari-system-helper.service komari-system-helper.socket
var Units embed.FS
