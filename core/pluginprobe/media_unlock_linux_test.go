package pluginprobe

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

func TestParseMediaUnlockFinalReport(t *testing.T) {
	output := "[ Globe (IPv4) ]\nPreview  YES\n测试时间: 2026-12-03\n" +
		"[ Globe (IPv4) ] ==========\nYouTube CDN  hk\nNetflix CDN  ERR (Network Err)\nLongest Provider Name NO (Region: cn)\n" +
		"[ Europe (IPv4) ] ==========\n[ GB ] ==========\nBBC iPlayer  YES (Region: gb)\n" +
		"[ AI (IPv6) ] ==========\nChatGPT  YES\n检测完毕\n"
	results, err := parseMediaUnlockOutput([]byte(output), 4, []uint32{0, 7, 11})
	if err != nil {
		t.Fatal(err)
	}
	type service struct {
		name, region, subgroup string
		status                 pluginjobv1.MediaUnlockStatus
	}
	var got []service
	for _, result := range results {
		got = append(got, service{result.Service, result.Region, result.Subgroup, result.Status})
	}
	want := []service{
		{"YouTube CDN", "HK", "", pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE},
		{"Netflix CDN", "", "", pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_ERROR},
		{"Longest Provider Name", "CN", "", pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_UNAVAILABLE},
		{"BBC iPlayer", "GB", "GB", pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed services = %+v, want %+v", got, want)
	}
}

func TestMediaUnlockEgressAddressPolicy(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "::1", "::ffff:127.0.0.1", "fc00::1", "64:ff9b::a00:1"} {
		ip := netip.MustParseAddr(address).Unmap()
		if mediaUnlockAllowedIP(ip, 4) || mediaUnlockAllowedIP(ip, 6) {
			t.Errorf("nonpublic address allowed: %s", ip)
		}
	}
	for family, address := range map[uint32]string{4: "1.1.1.1", 6: "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(address)
		if !mediaUnlockAllowedIP(ip, family) || mediaUnlockAllowedIP(ip, 10-family) {
			t.Errorf("public address accepted for wrong family: %s", ip)
		}
	}
}

func TestNativeMediaUnlockSandbox(t *testing.T) {
	path := os.Getenv("KOMARI_TEST_MEDIA_UNLOCK_HOST_TOOL")
	if path == "" {
		t.Skip("requires a native Linux root lab with the pinned MediaUnlockTest artifact")
	}
	manifest := &hostops.Manifest{
		HostTool: path, HostPolicyFile: filepath.Join(filepath.Dir(path), "policy.json"), ServiceName: "media-unlock-lab",
	}
	ctx, cancel := context.WithTimeout(t.Context(), 85*time.Second)
	defer cancel()
	if err := CheckTaskSandbox(ctx, manifest, pluginjob.TaskKey{Name: "mediaUnlock.probe", Version: 1}); err != nil {
		t.Fatal(err)
	}
	task, _ := pluginjob.ByName("mediaUnlock.probe")
	lease := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{Task: task.ID}}
	if err := task.DecodeParameters(lease, []byte(`{"groups":[11],"ipMode":4}`)); err != nil {
		t.Fatal(err)
	}
	result, err := RunTask(ctx, manifest, lease)
	if err != nil {
		t.Fatal(err)
	}
	report := &pluginjobv1.ReportPluginJobRequest{}
	if !task.SetResult(report, result) {
		t.Fatal("native output does not satisfy the typed result contract")
	}
	successful := 0
	for _, service := range report.GetMediaUnlockProbe().Services {
		if service.Group != 11 || service.IpFamily != 4 {
			t.Fatalf("unexpected service scope: %v", service)
		}
		if service.Status != pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_ERROR {
			successful++
		}
	}
	t.Logf("%d AI service results, %d provider determinations", len(report.GetMediaUnlockProbe().Services), successful)
	if successful == 0 {
		t.Fatal("the native probe could not determine any provider availability")
	}
}
