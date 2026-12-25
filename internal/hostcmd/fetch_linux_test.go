//go:build linux

package hostcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/komari-monitor/komari-agent/core/privileged"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
	hostv1 "github.com/r11234567/komari-proto/gen/go/komari/host/v1"
	"github.com/r11234567/komari-proto/signatures"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func helperReleaseFixture(t *testing.T) (*hostops.Trust, []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("\x7fELF publisher fixture")
	metadata, err := json.Marshal(testRelease(t, key, binary))
	if err != nil {
		t.Fatal(err)
	}
	trust := &hostops.Trust{ServiceUser: "komari", ReleaseKeys: []credentials.PinnedKey{{Algorithm: 1, KeyID: "stage6", Value: base64.StdEncoding.EncodeToString(pub)}}}
	return trust, binary, metadata
}

func releaseFixtureClient(t *testing.T, binary, metadata []byte, calls *int) *http.Client {
	t.Helper()
	return &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		(*calls)++
		base := "https://github.com/r11234567/komari-agent/releases/download/ci-stage6/komari-agent-rescue-" + runtime.GOOS + "-" + runtime.GOARCH
		if r.URL.String() != base && r.URL.String() != base+".release.json" {
			t.Errorf("unexpected publisher URL: %s", r.URL)
		}
		if len(r.Header) != 0 {
			t.Errorf("release fetch leaked headers: %v", r.Header)
		}
		data := binary
		if strings.HasSuffix(r.URL.Path, ".release.json") {
			data = metadata
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: make(http.Header)}, nil
	})}
}

func TestRescueDownloadVerifiesFixedPublisherAndSignature(t *testing.T) {
	trust, binary, metadata := helperReleaseFixture(t)
	calls := 0
	destDir := t.TempDir()
	gotPath, _, payload, err := downloadHelperToFile(context.Background(), trust, "ci-stage6", releaseFixtureClient(t, binary, metadata, &calls), destDir)
	if err != nil || payload.Version != "ci-stage6" || calls != 2 {
		t.Fatalf("download: version=%s calls=%d error=%v", payload.Version, calls, err)
	}
	got, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(got, binary) {
		t.Fatalf("staged helper bytes mismatch: err=%v len=%d", err, len(got))
	}
	for _, tc := range []struct {
		name             string
		binary, metadata []byte
	}{
		{"tampered binary", append(append([]byte{}, binary...), byte('!')), metadata},
		{"invalid manifest", binary, []byte(`{"payload":"broken"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			badDir := t.TempDir()
			if _, _, _, err := downloadHelperToFile(context.Background(), trust, "ci-stage6", releaseFixtureClient(t, tc.binary, tc.metadata, &calls), badDir); err == nil {
				t.Fatal("unverified download accepted")
			}
			if entries, err := os.ReadDir(badDir); err != nil || len(entries) != 0 {
				t.Fatalf("expected clean dir on failure, got %v (err=%v)", entries, err)
			}
		})
	}
	other, _, _ := helperReleaseFixture(t)
	otherDir := t.TempDir()
	if _, _, _, err = downloadHelperToFile(context.Background(), other, "ci-stage6", releaseFixtureClient(t, binary, metadata, &calls), otherDir); err == nil {
		t.Fatal("wrong publisher key accepted")
	}
	if entries, err := os.ReadDir(otherDir); err != nil || len(entries) != 0 {
		t.Fatalf("expected clean dir on wrong publisher key, got %v (err=%v)", entries, err)
	}
	for _, tc := range []struct {
		name         string
		status       int
		length       int64
		transportErr error
	}{
		{"404", 404, 0, nil}, {"oversized metadata", 200, 1 << 21, nil}, {"network failure", 0, 0, errors.New("fixture network unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				if tc.transportErr != nil {
					return nil, tc.transportErr
				}
				return &http.Response{StatusCode: tc.status, ContentLength: tc.length, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			if _, _, _, err := downloadHelperToFile(context.Background(), trust, "ci-stage6", client, t.TempDir()); err == nil {
				t.Fatal("unavailable release accepted")
			}
		})
	}
}

func TestPostQuantumRescueDownloadSelectsOnlyItsPublisherManifest(t *testing.T) {
	public, private, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("\x7fELF synthetic helper")
	digest := sha256.Sum256(binary)
	payload, err := json.Marshal(hostops.ReleasePayload{
		Schema: "komari.release.v1", Component: "komari-agent-rescue", Version: "ci-stage6",
		OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: hex.EncodeToString(digest[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signatures.Sign(signatures.MLDSA65, private, payload)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "isolated-pq-publisher"
	metadata, err := json.Marshal(hostops.ReleaseManifest{KeyID: keyID, Payload: payload, Signature: signature})
	if err != nil {
		t.Fatal(err)
	}
	trust := &hostops.Trust{AgentCAFile: "/etc/unused-test-ca", ReleaseKeys: []credentials.PinnedKey{
		{Algorithm: int32(signatures.MLDSA65), KeyID: keyID, Value: base64.StdEncoding.EncodeToString(public)},
	}}
	for _, status := range []int{http.StatusOK, http.StatusNotFound} {
		calls := 0
		client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			data, code := binary, http.StatusOK
			if calls == 1 {
				if !strings.HasSuffix(r.URL.Path, ".release.pq.json") {
					t.Errorf("PQ Host requested a different manifest: %s", r.URL.Path)
				}
				data, code = metadata, status
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})}
		gotPath, _, _, err := downloadHelperToFile(t.Context(), trust, "ci-stage6", client, t.TempDir())
		if status == http.StatusOK {
			if err != nil || calls != 2 {
				t.Fatalf("PQ download: calls=%d err=%v", calls, err)
			}
			got, readErr := os.ReadFile(gotPath)
			if readErr != nil || !bytes.Equal(got, binary) {
				t.Fatalf("PQ staged bytes mismatch: err=%v", readErr)
			}
		}
		if status == http.StatusNotFound && (err == nil || calls != 1) {
			t.Fatalf("missing PQ profile: calls=%d err=%v", calls, err)
		}
	}
}

func TestRescueDownloadRejectsMutableTagsAndUntrustedRedirects(t *testing.T) {
	for _, tag := range []string{"", "latest", ".", "../main", "https://host/x", "1.2.86?x", "1.2.86\n"} {
		if validateReleaseTag(tag) == nil {
			t.Errorf("unsafe release tag accepted: %q", tag)
		}
	}
	client := newReleaseClient()
	for _, raw := range []string{"http://github.com/x", "https://attacker.invalid/x", "https://github.com.attacker.invalid/x", "https://github.com:8443/x", "https://user:secret@github.com/x"} {
		u, _ := url.Parse(raw)
		if client.CheckRedirect(&http.Request{URL: u}, nil) == nil {
			t.Errorf("unsafe redirect accepted: %s", u.Host)
		}
	}
	u, _ := url.Parse("https://release-assets.githubusercontent.com/x")
	if err := client.CheckRedirect(&http.Request{URL: u}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRescueInstallConsentDoesNotChangeDaemonIdentity(t *testing.T) {
	trust, _, _ := helperReleaseFixture(t)
	p := &hostops.Policy{PrivilegeMode: 2}
	settings := privileged.Settings{RequiredPrivilegeMode: 2, RescueHelperEnabled: true}
	r := &configv1.PrivilegedRevision{Privileged: settings.Proto(), Authorization: &hostv1.HostAuthorization{TargetPrivilegeMode: 2, Actions: []hostv1.HostAction{2}}}
	if err := validateActions(nil, p, trust, r, serviceObservation{User: "komari"}); err != nil {
		t.Fatal("first install should await PAM rather than prior consent:", err)
	}
	if p.AllowRescueHelper || p.PrivilegeMode != 2 {
		t.Fatal("validation changed local consent or Agent identity")
	}
	p.ForceDenyRescueHelper = true
	if err := validateActions(nil, p, trust, r, serviceObservation{User: "komari"}); err == nil {
		t.Fatal("local force deny bypassed")
	}
	p.ForceDenyRescueHelper = false
	trust.ReleaseKeys = nil
	if err := validateActions(nil, p, trust, r, serviceObservation{User: "komari"}); err == nil {
		t.Fatal("missing publisher trust accepted")
	}
}

func TestHostRescuePrepareOnDemand(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("root cache is tested only on disposable CI")
	}
	service := os.Getenv("KOMARI_STAGE6_SERVICE") + "-fetch"
	if !hostops.ValidService(service) || service == "-fetch" {
		t.Fatal("isolated CI service required")
	}
	m := &hostops.Manifest{ServiceName: service}
	path := helperCache(m)
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(path)) })
	trust, binary, metadata := helperReleaseFixture(t)
	calls := 0
	client := releaseFixtureClient(t, binary, metadata, &calls)
	gotPath, version, err := prepareHelper(context.Background(), m, trust, "", "", "ci-stage6", client, t.TempDir(), os.Stdout)
	if err != nil || version != "ci-stage6" || calls != 2 {
		t.Fatalf("automatic first download: calls=%d version=%s error=%v", calls, version, err)
	}
	got, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(got, binary) {
		t.Fatalf("prepared helper bytes mismatch: err=%v", err)
	}
	if _, _, err = prepareHelper(context.Background(), m, trust, "", "", "ci-stage6", client, t.TempDir(), os.Stdout); err != nil || calls != 2 {
		t.Fatalf("verified cache should avoid download: calls=%d error=%v", calls, err)
	}
	if err = hostops.AtomicWrite(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = prepareHelper(context.Background(), m, trust, "", "", "ci-stage6", client, t.TempDir(), os.Stdout); err == nil || calls != 2 {
		t.Fatal("tampered cache accepted or fetched without diagnosing corruption")
	}
}

func TestReleaseDownloadURL(t *testing.T) {
	t.Setenv("KOMARI_GHPROXY", "")
	t.Setenv("GH_PROXY", "")
	wantDirect := "https://github.com/r11234567/komari-agent/releases/download/1.2.101/komari-agent-linux-amd64"
	if got := releaseDownloadURL("1.2.101", "komari-agent-linux-amd64"); got != wantDirect {
		t.Fatalf("direct URL = %q, want %q", got, wantDirect)
	}
	t.Setenv("KOMARI_GHPROXY", "https://mirror.example/")
	wantMirror := "https://mirror.example/" + wantDirect
	if got := releaseDownloadURL("1.2.101", "komari-agent-linux-amd64"); got != wantMirror {
		t.Fatalf("mirror URL = %q, want %q", got, wantMirror)
	}
	for _, bad := range []string{"http://insecure.example", "https://user:pass@mirror.example", "https://mirror.example?x=1", "https://mirror.example:8443", "https://mirror.example bad"} {
		t.Setenv("KOMARI_GHPROXY", bad)
		if got := releaseDownloadURL("1.2.101", "komari-agent-linux-amd64"); got != wantDirect {
			t.Fatalf("invalid proxy %q should fall back to direct URL, got %q", bad, got)
		}
	}
}
