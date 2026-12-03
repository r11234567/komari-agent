package pluginprobe

import (
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

const MaxGrants = 128
const HostToolFeature = "plugin-probe-cpu=v1"
const ProbeCommand = "plugin-probe-cpu"
const CheckCommand = "plugin-probe-check"

var pluginIDPattern = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")

type Grant struct {
	PluginID string                 `json:"plugin_id"`
	SHA256   string                 `json:"package_sha256"`
	Task     pluginjobv1.PluginTask `json:"task"`
	ID       string                 `json:"grant_id"`
}

func ValidateGrant(g Grant) error {
	digest, err := hex.DecodeString(g.SHA256)
	grantID, idErr := hex.DecodeString(g.ID)
	if !pluginIDPattern.MatchString(g.PluginID) || err != nil || len(digest) != 32 || strings.ToLower(g.SHA256) != g.SHA256 ||
		idErr != nil || len(grantID) != 16 || g.Task != pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE {
		return errors.New("invalid plugin approval")
	}
	return nil
}

func (g Grant) Proto() *pluginjobv1.PluginGrant {
	return &pluginjobv1.PluginGrant{PluginId: g.PluginID, PackageSha256: g.SHA256, Task: g.Task, GrantId: g.ID}
}

func (g Grant) Matches(other *pluginjobv1.PluginGrant) bool {
	return other != nil && g.PluginID == other.PluginId && g.SHA256 == other.PackageSha256 && g.Task == other.Task && g.ID == other.GrantId
}
