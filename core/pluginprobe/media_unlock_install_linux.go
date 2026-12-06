package pluginprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/komari-monitor/komari-agent/core/hostops"
)

var mediaUnlockAIPreset = []string{
	"chat.mistral.ai", "chatgpt.com", "claude.ai", "copilot.microsoft.com",
	"gemini.google.com", "grok.com", "poe.com", "unlock.icmp.ing",
	"www.coze.com", "www.dola.com", "www.kimi.com", "www.perplexity.ai",
}

var mediaUnlockStreamingPreset = []string{
	"ani.gamer.com.tw", "api.bilibili.com", "api.netflix.com", "app.mytvsuper.com",
	"auth.max.com", "dazn.com", "disneyplus.com", "discover.hulu.com",
	"open.spotify.com", "paramountplus.com", "unlock.icmp.ing", "www.bilibili.com",
	"www.crunchyroll.com", "www.disneyplus.com", "www.hulu.com", "www.netflix.com",
	"www.primevideo.com", "www.tiktok.com", "www.youtube.com",
}

// MediaUnlockPreset returns exact lowercase DNS destinations for a named preset
// ("ai", "streaming", or "all").
func MediaUnlockPreset(name string) []string {
	switch name {
	case "ai":
		return slices.Clone(mediaUnlockAIPreset)
	case "streaming":
		return slices.Clone(mediaUnlockStreamingPreset)
	case "all":
		seen := make(map[string]struct{}, len(mediaUnlockAIPreset)+len(mediaUnlockStreamingPreset))
		combined := make([]string, 0, len(mediaUnlockAIPreset)+len(mediaUnlockStreamingPreset))
		for _, host := range append(slices.Clone(mediaUnlockAIPreset), mediaUnlockStreamingPreset...) {
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			combined = append(combined, host)
		}
		slices.Sort(combined)
		return combined
	default:
		return nil
	}
}

// InitializeMediaUnlockPreset preserves existing site policy when restarting a
// setup. The caller serializes local host operations.
func InitializeMediaUnlockPreset(m *hostops.Manifest, name string) (bool, error) {
	if _, err := HostTrust(m); err != nil {
		return false, err
	}
	hosts := MediaUnlockPreset(name)
	if len(hosts) == 0 {
		return false, errors.New("unknown MediaUnlockTest destination preset")
	}
	path := mediaUnlockPolicyPath(m)
	if _, err := os.Lstat(path); err == nil {
		_, err := loadMediaUnlockPolicy(m)
		return false, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, hostops.WriteJSON(path, mediaUnlockPolicy{Hosts: hosts}, 0600)
}

// InstallMediaUnlock installs the release approved by this Agent build.
// alreadyInstalled reports whether the existing artifact was reused.
func InstallMediaUnlock(ctx context.Context, m *hostops.Manifest, arm string, client *http.Client, local *os.File) (alreadyInstalled bool, err error) {
	if _, err := HostTrust(m); err != nil {
		return false, err
	}
	arch := runtime.GOARCH
	if arch == "arm" {
		if arm != "5" && arm != "6" && arm != "7" {
			return false, errors.New("32-bit ARM requires --arm 5, 6 or 7 for the node CPU")
		}
		arch += arm
	} else if arm != "" {
		return false, errors.New("--arm is only used on 32-bit ARM")
	}
	digest, ok := mediaUnlockArtifacts[arch]
	if !ok {
		return false, errors.New("this architecture has no approved MediaUnlockTest release")
	}
	if !filepath.IsAbs(m.HostTool) {
		return false, errors.New("installation manifest has no absolute host tool path")
	}
	dir := filepath.Dir(m.HostTool)
	if err := hostops.TrustedPath(dir); err != nil {
		return false, err
	}
	if existing, err := openMediaUnlockArtifact(m, func(value string) bool { return value == digest }); err == nil {
		return true, existing.Close()
	}
	path := filepath.Join(dir, mediaUnlockExecutable)
	if _, err := os.Lstat(path); err == nil {
		if err := hostops.TrustedPath(path); err != nil {
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if local != nil {
		return false, installMediaUnlockArtifact(local, path, digest)
	}
	url := "https://github.com/HsukqiLee/MediaUnlockTest/releases/download/" + MediaUnlockRelease + "/unlock-test_linux_" + arch
	return false, downloadMediaUnlockArtifact(ctx, client, url, path, digest)
}

func downloadMediaUnlockArtifact(ctx context.Context, client *http.Client, url, path, digest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > mediaUnlockArtifactLimit {
		return errors.New("MediaUnlockTest release asset unavailable or exceeds size limit")
	}
	return installMediaUnlockArtifact(response.Body, path, digest)
}

func installMediaUnlockArtifact(source io.Reader, path, digest string) error {
	data, err := io.ReadAll(io.LimitReader(source, mediaUnlockArtifactLimit+1))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if len(data) > mediaUnlockArtifactLimit || hex.EncodeToString(sum[:]) != digest {
		return errors.New("MediaUnlockTest artifact does not match the approved release")
	}
	return hostops.AtomicWriteOwned(path, data, 0755, 0, 0)
}
