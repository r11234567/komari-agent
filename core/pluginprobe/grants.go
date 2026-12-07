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
const IPQAArchiveHostToolFeature = "plugin-probe-ipqa-archive=v1"
const MediaUnlockHostToolFeature = "plugin-probe-media-unlock=v1"
const SandboxExecHostToolFeature = "plugin-probe-sandbox-exec=v1"
const SandboxEgressHostToolFeature = "plugin-probe-sandbox-egress=v1"
const HostExecHostToolFeature = "plugin-probe-host-exec=v1"
const PluginPrepareFeature = "plugin-prepare=v1"
const SandboxDropNobodyFlag = "--sandbox-drop-nobody"
const ProbeCommand = "plugin-probe-cpu"
const CheckCommand = "plugin-probe-check"
const IPQAProbeCommand = "plugin-probe-ipqa"
const IPQAArchiveProbeCommand = "plugin-probe-ipqa-archive"
const MediaUnlockProbeCommand = "plugin-probe-media-unlock"
const SandboxExecCommand = "plugin-probe-sandbox-exec"
const SandboxExecNetCommand = "plugin-probe-sandbox-exec-net"

var pluginIDPattern = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$")

type sandboxSpec struct {
	command string
	feature string
}

var sandboxSpecs = map[pluginjob.TaskKey]sandboxSpec{
	{Name: "cpuSteal.sample", Version: 1}:   {command: ProbeCommand, feature: HostToolFeature},
	{Name: "ipqa.readSnapshot", Version: 1}: {command: IPQAProbeCommand, feature: IPQAHostToolFeature},
	{Name: "ipqa.readArchive", Version: 1}:  {command: IPQAArchiveProbeCommand, feature: IPQAArchiveHostToolFeature},
	{Name: "mediaUnlock.probe", Version: 1}: {command: MediaUnlockProbeCommand, feature: MediaUnlockHostToolFeature},
	{Name: "sandbox.exec", Version: 1}:      {command: SandboxExecCommand, feature: SandboxExecHostToolFeature},
	{Name: "sandbox.execNet", Version: 1}:   {command: SandboxExecNetCommand, feature: SandboxEgressHostToolFeature},
	{Name: "host.exec", Version: 1}:         {feature: HostExecHostToolFeature},
}

func IsSandboxCommand(command string) bool {
	if command == CheckCommand {
		return true
	}
	for _, spec := range sandboxSpecs {
		if spec.command != "" && spec.command == command {
			return true
		}
	}
	return false
}

func HostToolFeatures() string {
	features := make([]string, 0, len(sandboxSpecs)+1)
	for _, spec := range sandboxSpecs {
		features = append(features, spec.feature)
	}
	features = append(features, PluginPrepareFeature)
	slices.Sort(features)
	return strings.Join(features, " ")
}

type Grant struct {
	PluginID    string                 `json:"plugin_id"`
	SHA256      string                 `json:"package_sha256"`
	Task        pluginjobv1.PluginTask `json:"task,omitempty"`
	TaskName    string                 `json:"task_name,omitempty"`
	TaskVersion uint32                 `json:"task_version,omitempty"`
	ID          string                 `json:"grant_id"`
}

func ValidateGrant(g Grant) error {
	digest, err := hex.DecodeString(g.SHA256)
	grantID, idErr := hex.DecodeString(g.ID)
	_, known := g.RegisteredTask()
	if !pluginIDPattern.MatchString(g.PluginID) || err != nil || len(digest) != 32 || strings.ToLower(g.SHA256) != g.SHA256 ||
		idErr != nil || len(grantID) != 16 || !known {
		return errors.New("invalid plugin approval")
	}
	return nil
}

func (g Grant) RegisteredTask() (pluginjob.Task, bool) {
	if g.TaskName == "" && g.TaskVersion == 0 {
		return pluginjob.ByID(g.Task)
	}
	return pluginjob.ByGrant(&pluginjobv1.PluginGrant{Task: g.Task, TaskRef: &pluginjobv1.TaskRef{Name: g.TaskName, Version: g.TaskVersion}})
}

func (g Grant) Proto(versioned bool) *pluginjobv1.PluginGrant {
	task, known := g.RegisteredTask()
	if !known || (!versioned && task.ID == pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED) {
		return nil
	}
	grant := &pluginjobv1.PluginGrant{PluginId: g.PluginID, PackageSha256: g.SHA256, GrantId: g.ID}
	if versioned {
		grant.TaskRef = task.Key().Ref()
	} else {
		grant.Task = task.ID
	}
	return grant
}

func (g Grant) Matches(other *pluginjobv1.PluginGrant) bool {
	task, known := g.RegisteredTask()
	bound, valid := pluginjob.ByGrant(other)
	return known && valid && task.Key() == bound.Key() &&
		g.PluginID == other.PluginId && g.SHA256 == other.PackageSha256 && g.ID == other.GrantId
}
