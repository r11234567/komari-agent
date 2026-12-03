package pluginprobe

import (
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

const MaxGrants = 128
const HostToolFeature = "plugin-probe-cpu=v1"
const IPQAHostToolFeature = "plugin-probe-ipqa=v1"
const MediaUnlockHostToolFeature = "plugin-probe-media-unlock=v1"
const ProbeCommand = "plugin-probe-cpu"
const CheckCommand = "plugin-probe-check"
const IPQAProbeCommand = "plugin-probe-ipqa"
const MediaUnlockProbeCommand = "plugin-probe-media-unlock"

var pluginIDPattern = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")

type sandboxSpec struct {
	command string
	feature string
}

var sandboxSpecs = map[pluginjobv1.PluginTask]sandboxSpec{
	pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE:   {command: ProbeCommand, feature: HostToolFeature},
	pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT: {command: IPQAProbeCommand, feature: IPQAHostToolFeature},
	pluginjobv1.PluginTask_PLUGIN_TASK_MEDIA_UNLOCK_PROBE: {command: MediaUnlockProbeCommand, feature: MediaUnlockHostToolFeature},
}

func IsSandboxCommand(command string) bool {
	if command == CheckCommand {
		return true
	}
	for _, spec := range sandboxSpecs {
		if spec.command == command {
			return true
		}
	}
	return false
}

func HostToolFeatures() string {
	features := make([]string, 0, len(sandboxSpecs))
	for _, spec := range sandboxSpecs {
		features = append(features, spec.feature)
	}
	slices.Sort(features)
	return strings.Join(features, " ")
}

type Grant struct {
	PluginID string                 `json:"plugin_id"`
	SHA256   string                 `json:"package_sha256"`
	Task     pluginjobv1.PluginTask `json:"task"`
	ID       string                 `json:"grant_id"`
}

func ValidateGrant(g Grant) error {
	digest, err := hex.DecodeString(g.SHA256)
	grantID, idErr := hex.DecodeString(g.ID)
	_, known := pluginjob.ByID(g.Task)
	if !pluginIDPattern.MatchString(g.PluginID) || err != nil || len(digest) != 32 || strings.ToLower(g.SHA256) != g.SHA256 ||
		idErr != nil || len(grantID) != 16 || !known {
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
