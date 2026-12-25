//go:build linux

package hostcmd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/signatures"
)

func fetchHelper(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fetch-helper", flag.ContinueOnError)
	fs.SetOutput(out)
	manifest := fs.String("manifest", "", "installed service manifest")
	version := fs.String("version", "", "exact signed release tag (no latest or arbitrary URL)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if err := validateReleaseTag(*version); err != nil {
		return err
	}
	if err := requireRoot(); err != nil {
		return err
	}
	unlock, err := acquireHostLock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err := resolveManifest(*manifest)
	if err != nil {
		return err
	}
	trust, err := hostops.ReadTrust(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	_, payload, err := cacheHelper(ctx, m, trust, *version, newReleaseClient())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Verified and cached %s %s/%s sha256=%s; no service was installed or changed.\n", payload.Version, payload.OS, payload.Arch, payload.SHA256)
	return err
}

func configuredGHProxy() (base string, host string) {
	raw := strings.TrimSpace(os.Getenv("KOMARI_GHPROXY"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("GH_PROXY"))
	}
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", ""
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return "", ""
	}
	return strings.TrimRight(raw, "/"), strings.ToLower(parsed.Hostname())
}

func releaseDownloadURL(version, asset string) string {
	githubURL := "https://github.com/r11234567/komari-agent/releases/download/" + version + "/" + asset
	if proxy, _ := configuredGHProxy(); proxy != "" {
		return proxy + "/" + githubURL
	}
	return githubURL
}

func newReleaseClient() *http.Client {
	_, proxyHost := configuredGHProxy()
	return &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" && req.URL.Port() != "443" {
			return errors.New("invalid release redirect")
		}
		host := strings.ToLower(req.URL.Hostname())
		switch host {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
			return nil
		}
		if proxyHost != "" && host == proxyHost {
			return nil
		}
		return errors.New("release redirected outside the fixed publisher hosts")
	}}
}

func downloadHelperToFile(ctx context.Context, trust *hostops.Trust, version string, client *http.Client, destDir string) (string, hostops.ReleaseManifest, hostops.ReleasePayload, error) {
	var signed hostops.ReleaseManifest
	var payload hostops.ReleasePayload
	if err := validateReleaseTag(version); err != nil {
		return "", signed, payload, err
	}
	if len(trust.ReleaseKeys) == 0 {
		return "", signed, payload, errors.New("pin an independently verified release signing key first")
	}
	name := "komari-agent-rescue-" + runtime.GOOS + "-" + runtime.GOARCH
	base := releaseDownloadURL(version, name)
	downloadMeta := func(url string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.ContentLength > limit {
			return nil, errors.New("release asset unavailable or exceeds size limit")
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if int64(len(b)) > limit {
			return nil, errors.New("release asset exceeds size limit")
		}
		return b, err
	}
	manifestSuffix := ".release.json"
	if trust.ReleaseAlgorithm() == signatures.MLDSA65 {
		manifestSuffix = ".release.pq.json"
	}
	metadata, err := downloadMeta(base+manifestSuffix, 16<<10)
	if err != nil {
		return "", signed, payload, err
	}
	if err = json.Unmarshal(metadata, &signed); err != nil {
		return "", signed, payload, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return "", signed, payload, err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", signed, payload, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > 256<<20 {
		return "", signed, payload, errors.New("release asset unavailable or exceeds size limit")
	}
	stagedPath := filepath.Join(destDir, "komari-agent-rescue")
	digest, err := copyAndVerifyELF(res.Body, stagedPath, 256<<20)
	if err != nil {
		return "", signed, payload, err
	}
	payload, err = hostops.VerifyComponentReleaseDigestWithPublisher(trust.ReleaseAlgorithm(), trust.ReleaseKeys, signed, digest, "komari-agent-rescue")
	if err != nil {
		_ = os.Remove(stagedPath)
		return "", signed, payload, err
	}
	if payload.Version != version {
		_ = os.Remove(stagedPath)
		return "", signed, payload, errors.New("signed release does not match the requested exact tag")
	}
	return stagedPath, signed, payload, nil
}

func helperCache(m *hostops.Manifest) string {
	return filepath.Join("/var/cache/komari", m.ServiceName, "komari-agent-rescue")
}

// cacheHelper is called only by a root CLI holding the host lock. Caller apply
// has already obtained fresh PAM authentication; fetch-helper only stages files.
func cacheHelper(ctx context.Context, m *hostops.Manifest, trust *hostops.Trust, version string, client *http.Client) (string, hostops.ReleasePayload, error) {
	path := helperCache(m)
	if err := ensureTrustedDir(filepath.Dir(path)); err != nil {
		return "", hostops.ReleasePayload{}, err
	}
	stageDir, err := os.MkdirTemp(filepath.Dir(path), "stage-")
	if err != nil {
		return "", hostops.ReleasePayload{}, err
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return "", hostops.ReleasePayload{}, err
	}
	stagedPath, signed, payload, err := downloadHelperToFile(ctx, trust, version, client, stageDir)
	if err != nil {
		return "", payload, err
	}
	if err = hostops.AtomicCopyFile(path, stagedPath, 0o600); err != nil {
		return "", payload, err
	}
	if err = hostops.WriteJSON(path+".release.json", signed, 0o644); err != nil {
		return "", payload, err
	}
	return path, payload, nil
}

func stageVerifiedHelper(trust *hostops.Trust, artifact, release, dstPath string) (hostops.ReleasePayload, error) {
	var signed hostops.ReleaseManifest
	if err := hostops.ReadJSON(release, &signed, true); err != nil {
		return hostops.ReleasePayload{}, err
	}
	digest, err := stageVerifiedELFFile(artifact, dstPath, 256<<20)
	if err != nil {
		return hostops.ReleasePayload{}, err
	}
	payload, err := hostops.VerifyComponentReleaseDigestWithPublisher(trust.ReleaseAlgorithm(), trust.ReleaseKeys, signed, digest, "komari-agent-rescue")
	if err != nil {
		_ = os.Remove(dstPath)
		return payload, err
	}
	return payload, nil
}

func prepareHelper(ctx context.Context, m *hostops.Manifest, trust *hostops.Trust, artifact, release, version string, client *http.Client, stageDir string, out io.Writer) (string, string, error) {
	stagedPath := filepath.Join(stageDir, "komari-agent-rescue")
	if artifact != "" {
		payload, err := stageVerifiedHelper(trust, artifact, release, stagedPath)
		if err != nil {
			return "", "", err
		}
		return stagedPath, payload.Version, nil
	}
	if err := validateReleaseTag(version); err != nil {
		return "", "", err
	}
	path := helperCache(m)
	payload, err := stageVerifiedHelper(trust, path, path+".release.json", stagedPath)
	if err == nil && payload.Version == version {
		fmt.Fprintf(out, "Using verified cached rescue release %s.\n", version)
		return stagedPath, payload.Version, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("invalid rescue cache: %w", err)
	}
	fmt.Fprintf(out, "Fetching rescue release %s from the fixed publisher for %s/%s; verifying signature and SHA-256 before changing services.\n", version, runtime.GOOS, runtime.GOARCH)
	cachedPath, payload, err := cacheHelper(ctx, m, trust, version, client)
	if err != nil {
		return "", "", err
	}
	if err := hostops.AtomicCopyFile(stagedPath, cachedPath, 0o600); err != nil {
		return "", "", err
	}
	return stagedPath, payload.Version, nil
}
