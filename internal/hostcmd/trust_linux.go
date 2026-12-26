//go:build linux

package hostcmd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/komari-monitor/komari-agent/core/credentials"
	"github.com/komari-monitor/komari-agent/core/hostops"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/signatures"
)

func resolveManifest(path string) (*hostops.Manifest, error) {
	if path == "" {
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(filepath.Dir(executable), "service-config.json")
	}
	m, err := hostops.ReadManifest(path)
	if err != nil {
		return nil, err
	}
	if m.Version != 2 || m.InitSystem != "systemd" || !hostops.ValidService(m.ServiceName) || strings.HasSuffix(m.ServiceName, ".service") {
		return nil, errors.New("trusted Linux systemd service manifest required")
	}
	for _, p := range []string{m.Executable, m.HostTool, m.ManifestPath, m.HostPolicyFile} {
		if err = hostops.TrustedPath(p); err != nil {
			return nil, err
		}
	}
	return m, nil
}

var enableTrustTimerAfterPinFn = ensurePanelTrustTimerCurrent

func enableTimerAfterTrustPin(m *hostops.Manifest, out io.Writer) bool {
	if m == nil || m.InitSystem != "systemd" {
		return false
	}
	if err := enableTrustTimerAfterPinFn(m); err != nil {
		fmt.Fprintf(out, "Warning: host trust saved, but failed to enable automatic trust/upgrade timer: %v\n", err)
		return false
	}
	return true
}
func trust(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	fs.SetOutput(out)
	manifest := fs.String("manifest", "", "installed service manifest")
	endpoint := fs.String("endpoint", "", "administrator-verified panel HTTPS endpoint")
	agent := fs.String("agent-id", "", "enrolled node UUID")
	key := fs.String("panel-public-key", "", "independently verified base64 panel signing public key")
	kid := fs.String("panel-key-id", "", "verified panel signing key ID")
	rkey := fs.String("release-public-key", "", "verified base64 release signing public key")
	rkid := fs.String("release-key-id", "", "verified release signing key ID")
	account := fs.String("service-user", "", "original non-root service account for demotion")
	helper := fs.Bool("allow-rescue-helper", false, "allow separately approved helper installation")
	denyHelper := fs.Bool("deny-rescue-helper", false, "prohibit rescue installation, including locally approved tasks")
	access := fs.String("access-config", "", "absolute root-owned JSON file with paired Cloudflare Access credentials")
	caFile := fs.String("pq-ca", "", "absolute root-owned PEM file with the post-quantum Agent CA")
	pinFile := fs.String("pq-pin-file", "", "absolute root-owned file with the verified ML-DSA-65 panel transport public key")
	fingerprint := fs.String("panel-fingerprint", "", "verified SHA-256 fingerprint shown on the panel's bind page")
	migrate := fs.Bool("migrate-pq", false, "replace existing host trust for the same Agent with verified post-quantum trust")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *helper && *denyHelper {
		return errors.New("--allow-rescue-helper and --deny-rescue-helper are mutually exclusive")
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
	if *account == "" {
		*account = m.ServiceUser
	}
	u, err := user.Lookup(*account)
	if err != nil {
		return err
	}
	if u.Uid == "0" {
		return errors.New("--service-user must name the original non-root account, including on a root installation")
	}
	algorithm := signatures.Ed25519
	if *caFile != "" {
		*caFile = filepath.Clean(*caFile)
		if err := hostops.TrustedPath(*caFile); err != nil {
			return err
		}
		if *access != "" {
			return errors.New("post-quantum Host trust connects directly and cannot use Cloudflare Access credentials")
		}
		algorithm = signatures.MLDSA65
	}
	if *pinFile != "" {
		*pinFile = filepath.Clean(*pinFile)
		if err := hostops.TrustedPath(*pinFile); err != nil {
			return err
		}
		algorithm = signatures.MLDSA65
	}
	t := hostops.Trust{Version: 2, AgentID: *agent, Endpoint: strings.TrimRight(*endpoint, "/"), ServiceID: m.ServiceName, ServiceUser: *account, AgentCAFile: *caFile, AgentPinFile: *pinFile, PanelKeys: []credentials.PinnedKey{{Algorithm: int32(algorithm), KeyID: *kid, Value: *key}}}
	t.AccessConfigFile = *access
	localAccess, err := hostops.ReadAccess(&t)
	if err != nil {
		return err
	}
	if *fingerprint != "" {
		if *kid != "" || *key != "" || *caFile != "" || *pinFile != "" {
			return errors.New("--panel-fingerprint supplies the panel trust; omit other panel keys and CA settings")
		}
		header := make(http.Header)
		header.Set("Cf-Access-Client-Id", localAccess.ClientID)
		header.Set("Cf-Access-Client-Secret", localAccess.ClientSecret)
		panelKey, err := agenttransport.FetchPanelKey(context.Background(), nil, t.Endpoint, *fingerprint, header)
		if err != nil {
			return err
		}
		algorithm = signatures.MLDSA65
		digest := sha256.Sum256(panelKey)
		t.AgentPanelKey = base64.StdEncoding.EncodeToString(panelKey)
		t.PanelKeys = []credentials.PinnedKey{{Algorithm: int32(algorithm), KeyID: base64.RawURLEncoding.EncodeToString(digest[:16]), Value: t.AgentPanelKey}}
		t.ReleaseKeys = []credentials.PinnedKey{hostops.OfficialPQPublisher()}
	}
	if *rkey != "" || *rkid != "" {
		t.ReleaseKeys = []credentials.PinnedKey{{Algorithm: int32(algorithm), KeyID: *rkid, Value: *rkey}}
	}
	if err = t.Validate(); err != nil {
		return err
	}
	if *migrate {
		if err := noPendingHostTransaction(m); err != nil {
			return err
		}
		if err := rejectPendingSoftwareUpgrade(m); err != nil {
			return err
		}
		old, err := hostops.ReadTrust(m)
		if err != nil {
			return err
		}
		if algorithm != signatures.MLDSA65 || old.AgentID != t.AgentID || old.ServiceUser != t.ServiceUser || *helper || *denyHelper {
			return errors.New("post-quantum migration must preserve the existing Host identity and policy")
		}
		if _, err := t.PanelHTTPClient(nil); err != nil {
			return err
		}
		if err := hostops.WriteJSON(hostops.TrustPath(m), t, 0o644); err != nil {
			return err
		}
		if enableTimerAfterTrustPin(m, out) {
			fmt.Fprintln(out, "Automatic panel trust-renewal and upgrade timer enabled.")
		}
		return nil
	}
	if _, err = os.Lstat(hostops.TrustPath(m)); !os.IsNotExist(err) {
		return errors.New("host trust already exists; rotate the root-owned trust file after independently verifying the new keys")
	}
	if err = installPAM(); err != nil {
		return err
	}
	p, err := hostops.ReadPolicy(m)
	if err != nil {
		return err
	}
	p.AllowRescueHelper = *helper
	p.ForceDenyRescueHelper = *denyHelper
	if err = hostops.WriteJSON(m.HostPolicyFile, p, 0o644); err != nil {
		return err
	}
	if err = hostops.WriteJSON(hostops.TrustPath(m), t, 0o644); err != nil {
		return err
	}
	timerEnabled := enableTimerAfterTrustPin(m, out)
	msg := "Pinned independent host trust and dedicated PAM profile. No service identity changed. Install pamtester if missing, then restart the agent to advertise host actions."
	if timerEnabled {
		msg = "Pinned independent host trust, dedicated PAM profile, and enabled automatic trust-renewal/upgrade timer. No service identity changed. Install pamtester if missing, then restart the agent to advertise host actions."
	}
	_, err = fmt.Fprintln(out, msg)
	return err
}
