package hostcmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	"github.com/r11234567/komari-proto/pluginjob"
)

func TestIsShadowPasswordLocked(t *testing.T) {
	cases := []struct {
		name   string
		shadow string
		want   bool
	}{
		{"locked-bang", "root:!:19800:0:99999:7:::\n", true},
		{"locked-star", "root:*:19800:0:99999:7:::\n", true},
		{"locked-prefix", "root:!$y$j9T$abc:19800:0:99999:7:::\n", true},
		{"empty-hash", "root::19800:0:99999:7:::\n", true},
		{"missing-root", "nobody:*:19800:0:99999:7:::\n", true},
		{"unlocked-hash", "root:$y$j9T$abc:19800:0:99999:7:::\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isShadowPasswordLocked(tc.shadow, "root"); got != tc.want {
				t.Fatalf("isShadowPasswordLocked(%q) = %t, want %t", tc.shadow, got, tc.want)
			}
		})
	}
}

func TestHasAgentCgroup(t *testing.T) {
	if !hasAgentCgroup("0::/system.slice/komari-agent.service\n") {
		t.Fatal("expected komari-agent.service cgroup to be detected")
	}
	if !hasAgentCgroup("0::/system.slice/komari-node2.service\n", "komari-node2") {
		t.Fatal("expected custom service cgroup komari-node2.service to be detected")
	}
	if !hasAgentCgroup("0::/system.slice/komari-node2-rescue.service\n", "komari-node2") {
		t.Fatal("expected custom rescue service cgroup to be detected")
	}
	if hasAgentCgroup("0::/user.slice/user-0.slice/session-4.scope\n", "komari-node2") {
		t.Fatal("user SSH session cgroup should not be flagged as komari-agent")
	}
}

func TestApplyPluginJobGrantsPrunesStaleDigests(t *testing.T) {
	oldDigest := strings.Repeat("a", 64)
	newDigest := strings.Repeat("b", 64)
	taskCPU := pluginjob.TaskKey{Name: "cpuSteal.sample", Version: 1}
	taskMedia := pluginjob.TaskKey{Name: "mediaUnlock.probe", Version: 1}

	policy := pluginprobe.LocalPolicy{
		AgentID: "node-1",
		Service: "komari-agent",
		Grants: []pluginprobe.Grant{
			{PluginID: "unlock-test", SHA256: oldDigest, TaskName: taskMedia.Name, TaskVersion: 1, ID: strings.Repeat("1", 32)},
			{PluginID: "cpu-steal", SHA256: oldDigest, TaskName: taskCPU.Name, TaskVersion: 1, ID: strings.Repeat("2", 32)},
		},
	}
	newGrants, err := buildPluginJobGrants("unlock-test", newDigest, []pluginjob.TaskKey{taskMedia})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := applyPluginJobGrants(policy, "unlock-test", newDigest, []pluginjob.TaskKey{taskMedia}, newGrants, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Grants) != 2 {
		t.Fatalf("expected old unlock-test digest pruned leaving 2 grants, got %d", len(updated.Grants))
	}
	for _, g := range updated.Grants {
		if g.PluginID == "unlock-test" && g.SHA256 != newDigest {
			t.Fatalf("stale grant for unlock-test remained: %+v", g)
		}
		if g.PluginID == "cpu-steal" && g.SHA256 != oldDigest {
			t.Fatalf("unrelated plugin grant was modified: %+v", g)
		}
	}
}

func TestResolveLocalAuthMode(t *testing.T) {
	if _, err := resolveLocalAuthMode(true, true); err == nil {
		t.Fatal("expected explicit error when KOMARI_HOST_REQUIRE_PAM=1 and root password is locked")
	}
	if usePAM, err := resolveLocalAuthMode(false, true); err != nil || usePAM {
		t.Fatalf("locked root without requirePAM = (%t, %v), want (false, nil)", usePAM, err)
	}
	if usePAM, err := resolveLocalAuthMode(false, false); err != nil || !usePAM {
		t.Fatalf("unlocked root = (%t, %v), want (true, nil)", usePAM, err)
	}
}

func TestPreparePluginValidation(t *testing.T) {
	var out bytes.Buffer
	if err := preparePlugin([]string{"--manifest", "/etc/komari/services/komari-agent.json", "--media-preset", "bad"}, &out); err == nil {
		t.Fatal("expected unsupported media preset error")
	}
	if err := preparePlugin([]string{"--manifest", "/etc/komari/services/komari-agent.json", "--ipqa-timer", "invalid"}, &out); err == nil {
		t.Fatal("expected invalid ipqa-timer error")
	}
	if err := authorizeSandboxEgress([]string{}, &out); err == nil {
		t.Fatal("expected authorizeSandboxEgress error without --manifest")
	}
}

func TestEnableSandboxEgressPolicyClearsDenyFlag(t *testing.T) {
	policy := pluginprobe.LocalPolicy{
		AllowSandboxEgress: true,
		DenySandboxEgress:  true,
	}
	if !enableSandboxEgressPolicy(&policy) {
		t.Fatal("expected policy update when DenySandboxEgress is set")
	}
	if !policy.AllowSandboxEgress || policy.DenySandboxEgress {
		t.Fatalf("unexpected policy after enable: %+v", policy)
	}
	if enableSandboxEgressPolicy(&policy) {
		t.Fatal("expected no-op once AllowSandboxEgress=true and DenySandboxEgress=false")
	}
}
