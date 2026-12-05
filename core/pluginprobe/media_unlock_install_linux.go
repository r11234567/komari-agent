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

	"github.com/komari-monitor/komari-agent/core/hostops"
)

// InstallMediaUnlock installs the release approved by this Agent build.
// alreadyInstalled reports whether the existing artifact was reused.
func InstallMediaUnlock(ctx context.Context, m *hostops.Manifest, arm string, client *http.Client) (alreadyInstalled bool, err error) {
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
	data, err := io.ReadAll(io.LimitReader(response.Body, mediaUnlockArtifactLimit+1))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if len(data) > mediaUnlockArtifactLimit || hex.EncodeToString(sum[:]) != digest {
		return errors.New("downloaded MediaUnlockTest does not match the approved release")
	}
	return hostops.AtomicWriteOwned(path, data, 0755, 0, 0)
}
