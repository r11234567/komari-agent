package hostcmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/komari-monitor/komari-agent/core/credentials"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
)

const (
	panelUpgradeIntentSchema = "komari-agent-upgrade-v1"
	panelUpgradeStatusSchema = "komari-agent-upgrade-status-v1"
	panelUpgradeStatusFile   = "panel-upgrade-status.json"
	panelUpgradeTerminalFile = "panel-upgrade-terminal.json"
	maxUpgradeStatusMessage  = 512
)

// PanelUpgradeStatusReport is signed by the enrolled Agent key and sent to the
// panel so operators can observe real-time upgrade progress and failure reasons.
type PanelUpgradeStatusReport struct {
	AgentID       string `json:"agent_id"`
	Nonce         string `json:"nonce"`
	TargetVersion string `json:"target_version"`
	Phase         string `json:"phase"`
	Message       string `json:"message"`
	ReportedAt    string `json:"reported_at"`
	Algorithm     string `json:"algorithm"`
	Signature     string `json:"signature"`
}

func truncateStatusMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	if len(msg) <= maxUpgradeStatusMessage {
		return msg
	}
	return msg[:maxUpgradeStatusMessage]
}

func panelUpgradeStatusSigningBytes(report PanelUpgradeStatusReport) ([]byte, error) {
	tuple := []string{
		panelUpgradeStatusSchema,
		report.AgentID,
		report.Nonce,
		report.TargetVersion,
		report.Phase,
		report.Message,
		report.ReportedAt,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(tuple); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func signPanelUpgradeStatus(report PanelUpgradeStatusReport, alg securityv1.SignatureAlgorithm, priv []byte) (PanelUpgradeStatusReport, error) {
	switch alg {
	case signatures.MLDSA65:
		report.Algorithm = "ML-DSA-65"
	case signatures.Ed25519:
		report.Algorithm = "Ed25519"
	default:
		return PanelUpgradeStatusReport{}, fmt.Errorf("unsupported status signing algorithm %s", alg)
	}
	report.Message = truncateStatusMessage(report.Message)
	if report.ReportedAt == "" {
		report.ReportedAt = time.Now().UTC().Format(time.RFC3339)
	}
	payload, err := panelUpgradeStatusSigningBytes(report)
	if err != nil {
		return PanelUpgradeStatusReport{}, err
	}
	sig, err := signatures.Sign(alg, priv, payload)
	if err != nil {
		return PanelUpgradeStatusReport{}, err
	}
	report.Signature = base64.StdEncoding.EncodeToString(sig)
	return report, nil
}

// PanelUpgradeIntent is a panel-signed request asking komari-host to upgrade
// the local installation to an exact publisher-signed release tag. It does not
// replace release signature verification against ReleaseKeys.
type PanelUpgradeIntent struct {
	AgentID       string `json:"agent_id"`
	TargetVersion string `json:"target_version"`
	Nonce         string `json:"nonce"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
	KeyID         string `json:"key_id"`
	Algorithm     string `json:"algorithm"`
	Signature     string `json:"signature"`
}

type appliedUpgradeRecord struct {
	Version  string    `json:"version"`
	Nonce    string    `json:"nonce"`
	IssuedAt string    `json:"issued_at,omitempty"`
	At       time.Time `json:"at"`
}

// terminalUpgradeRecord records a failed or rolled-back nonce so the periodic
// renewal timer does not repeatedly download binaries, stop healthy services,
// and fail again for the same intent. A newly scheduled intent uses a new nonce.
type terminalUpgradeRecord struct {
	Nonce         string    `json:"nonce"`
	TargetVersion string    `json:"target_version"`
	Phase         string    `json:"phase"`
	Message       string    `json:"message,omitempty"`
	At            time.Time `json:"at"`
}

func shouldSkipTerminalUpgrade(intent PanelUpgradeIntent, terminal *terminalUpgradeRecord, allowDowngrade bool) bool {
	if allowDowngrade || terminal == nil || terminal.Nonce == "" || terminal.Nonce != intent.Nonce {
		return false
	}
	return terminal.Phase == "failed" || terminal.Phase == "rolled_back"
}

func panelUpgradeSigningBytes(intent PanelUpgradeIntent) ([]byte, error) {
	tuple := []string{
		panelUpgradeIntentSchema,
		intent.AgentID,
		intent.TargetVersion,
		intent.Nonce,
		intent.IssuedAt,
		intent.ExpiresAt,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(tuple); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func parseUpgradeAlgorithm(name string) (securityv1.SignatureAlgorithm, error) {
	switch name {
	case "ML-DSA-65":
		return signatures.MLDSA65, nil
	case "Ed25519":
		return signatures.Ed25519, nil
	default:
		return securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED, fmt.Errorf("unsupported upgrade intent algorithm %q", name)
	}
}

func validateReleaseTag(version string) error {
	if version == "" || len(version) > 100 || strings.Contains(version, "..") {
		return errors.New("an exact release tag is required (release builds embed it; local builds require explicitly staged artifacts)")
	}
	for _, r := range version {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-+", r)) {
			return errors.New("invalid release tag")
		}
	}
	if version == "latest" || version == "." {
		return errors.New("an exact release tag is required")
	}
	return nil
}

func normalizeUpgradeVersion(version string) string {
	return strings.TrimPrefix(strings.TrimSpace(version), "v")
}

// parseSnapshotTimestamp extracts the numeric build timestamp from a
// "Snapshot-<digits>" tag (e.g., Snapshot-2612230953) so newer snapshots can
// upgrade older snapshots monotonically.
func parseSnapshotTimestamp(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < len("Snapshot-")+8 || !strings.EqualFold(s[:len("Snapshot-")], "Snapshot-") {
		return 0, false
	}
	digits := s[len("Snapshot-"):]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func verifyPanelUpgradeIntent(intent PanelUpgradeIntent, expectedAgentID string, panelKeys []credentials.PinnedKey, now time.Time) error {
	if expectedAgentID == "" || intent.AgentID != expectedAgentID {
		return errors.New("upgrade intent agent_id mismatch")
	}
	if err := validateReleaseTag(intent.TargetVersion); err != nil {
		return err
	}
	if strings.TrimSpace(intent.Nonce) == "" || len(intent.Nonce) > 128 {
		return errors.New("upgrade intent nonce is invalid")
	}
	if intent.KeyID == "" {
		return errors.New("upgrade intent key_id is required")
	}
	issuedAt, err := time.Parse(time.RFC3339, intent.IssuedAt)
	if err != nil {
		return fmt.Errorf("invalid upgrade intent issued_at: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, intent.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid upgrade intent expires_at: %w", err)
	}
	if !expiresAt.After(issuedAt) {
		return errors.New("upgrade intent expires_at must be after issued_at")
	}
	if now.After(expiresAt) {
		return errors.New("upgrade intent has expired")
	}
	if issuedAt.After(now.Add(5 * time.Minute)) {
		return errors.New("upgrade intent issued_at is too far in the future")
	}
	alg, err := parseUpgradeAlgorithm(intent.Algorithm)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(intent.Signature)
	if err != nil {
		return fmt.Errorf("invalid upgrade intent signature encoding: %w", err)
	}
	message, err := panelUpgradeSigningBytes(intent)
	if err != nil {
		return err
	}
	for _, k := range panelKeys {
		if k.KeyID != intent.KeyID || k.Algorithm != int32(alg) {
			continue
		}
		if k.NotBefore.After(now) || (k.NotAfter != nil && !now.Before(*k.NotAfter)) {
			continue
		}
		pub, decErr := base64.StdEncoding.DecodeString(k.Value)
		if decErr != nil {
			continue
		}
		if signatures.Verify(alg, pub, message, sig) {
			return nil
		}
	}
	return errors.New("upgrade intent signature is not trusted by pinned panel keys")
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   []string
}

func parseSemver(raw string) (parsedSemver, error) {
	s := normalizeUpgradeVersion(raw)
	if s == "" {
		return parsedSemver{}, errors.New("empty version")
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var prePart string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prePart = s[idx+1:]
		s = s[:idx]
		if prePart == "" {
			return parsedSemver{}, fmt.Errorf("invalid semver prerelease in %q", raw)
		}
	}
	core := strings.Split(s, ".")
	if len(core) != 3 {
		return parsedSemver{}, fmt.Errorf("invalid semver %q", raw)
	}
	nums := make([]int, 3)
	for i, part := range core {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return parsedSemver{}, fmt.Errorf("invalid semver component in %q", raw)
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return parsedSemver{}, fmt.Errorf("invalid semver component in %q", raw)
		}
		nums[i] = n
	}
	var pre []string
	if prePart != "" {
		pre = strings.Split(prePart, ".")
		for _, id := range pre {
			if id == "" {
				return parsedSemver{}, fmt.Errorf("invalid semver prerelease identifier in %q", raw)
			}
		}
	}
	return parsedSemver{major: nums[0], minor: nums[1], patch: nums[2], pre: pre}, nil
}

func compareSemver(a, b string) (int, error) {
	va, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if va.major != vb.major {
		if va.major < vb.major {
			return -1, nil
		}
		return 1, nil
	}
	if va.minor != vb.minor {
		if va.minor < vb.minor {
			return -1, nil
		}
		return 1, nil
	}
	if va.patch != vb.patch {
		if va.patch < vb.patch {
			return -1, nil
		}
		return 1, nil
	}
	if len(va.pre) == 0 && len(vb.pre) == 0 {
		return 0, nil
	}
	if len(va.pre) == 0 {
		return 1, nil
	}
	if len(vb.pre) == 0 {
		return -1, nil
	}
	limit := len(va.pre)
	if len(vb.pre) < limit {
		limit = len(vb.pre)
	}
	for i := 0; i < limit; i++ {
		if va.pre[i] == vb.pre[i] {
			continue
		}
		na, errA := strconv.Atoi(va.pre[i])
		nb, errB := strconv.Atoi(vb.pre[i])
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1, nil
			}
			return 1, nil
		case errA == nil:
			return -1, nil
		case errB == nil:
			return 1, nil
		default:
			if va.pre[i] < vb.pre[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	if len(va.pre) < len(vb.pre) {
		return -1, nil
	}
	if len(va.pre) > len(vb.pre) {
		return 1, nil
	}
	return 0, nil
}

func parseSnapshotTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < len("Snapshot-0000000000") || !strings.HasPrefix(strings.ToLower(s), "snapshot-") {
		return time.Time{}, false
	}
	digits := s[len("Snapshot-"):]
	var layout string
	switch len(digits) {
	case 10:
		layout = "0601021504"
	case 12:
		layout = "200601021504"
	case 14:
		layout = "20060102150405"
	default:
		return time.Time{}, false
	}
	parsed, err := time.ParseInLocation(layout, digits, time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func currentReleaseBuildTime() time.Time {
	if raw := strings.TrimSpace(ReleaseBuildTime); raw != "" {
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			return parsed.UTC()
		}
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.time" {
				if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(setting.Value)); err == nil {
					return parsed.UTC()
				}
			}
		}
	}
	return time.Time{}
}

// checkPanelUpgradePolicy enforces nonce/issued_at replay protection and
// monotonic semver upgrades unless allowDowngrade is explicitly set.
func checkPanelUpgradePolicy(intent PanelUpgradeIntent, currentVersion string, applied *appliedUpgradeRecord, allowDowngrade bool) (bool, error) {
	return checkPanelUpgradePolicyWithBuildTime(intent, currentVersion, currentReleaseBuildTime(), applied, allowDowngrade)
}

func checkPanelUpgradePolicyWithBuildTime(intent PanelUpgradeIntent, currentVersion string, currentBuildTime time.Time, applied *appliedUpgradeRecord, allowDowngrade bool) (bool, error) {
	effectiveCurrent := strings.TrimSpace(currentVersion)
	if effectiveCurrent == "" && applied != nil {
		effectiveCurrent = strings.TrimSpace(applied.Version)
	}
	if applied != nil {
		if applied.Nonce != "" && applied.Nonce == intent.Nonce {
			return true, nil
		}
		if applied.IssuedAt != "" {
			prevIssuedAt, prevErr := time.Parse(time.RFC3339, applied.IssuedAt)
			intentIssuedAt, intentErr := time.Parse(time.RFC3339, intent.IssuedAt)
			if prevErr == nil && intentErr == nil && intentIssuedAt.Before(prevIssuedAt) {
				skew := prevIssuedAt.Sub(intentIssuedAt)
				cmp, cmpErr := compareSemver(intent.TargetVersion, effectiveCurrent)
				if !(effectiveCurrent != "" && cmpErr == nil && cmp > 0 && skew <= 5*time.Minute) {
					return false, fmt.Errorf("rejected replayed or stale upgrade intent (issued_at %s < applied watermark %s)", intent.IssuedAt, applied.IssuedAt)
				}
			}
		}
	}
	if effectiveCurrent != "" {
		cmp, err := compareSemver(intent.TargetVersion, effectiveCurrent)
		if err != nil {
			if normalizeUpgradeVersion(intent.TargetVersion) == normalizeUpgradeVersion(effectiveCurrent) {
				return true, nil
			}
			// Allow monotonic Snapshot-YYMMDDHHMM -> newer Snapshot-YYMMDDHHMM upgrades.
			targetSnap, targetIsSnap := parseSnapshotTimestamp(intent.TargetVersion)
			currentSnap, currentIsSnap := parseSnapshotTimestamp(effectiveCurrent)
			if targetIsSnap && currentIsSnap {
				if targetSnap == currentSnap {
					return true, nil
				}
				if targetSnap < currentSnap && !allowDowngrade {
					return false, fmt.Errorf("refusing to downgrade snapshot from %s to %s without --allow-downgrade", effectiveCurrent, intent.TargetVersion)
				}
				// Proceed to applied.Version deduplication check below.
			} else {
				// Allow non-semver builds (e.g., Snapshot-* / dev-*) to upgrade automatically
				// to a valid 3-part semver release without requiring --allow-downgrade.
				_, targetErr := parseSemver(intent.TargetVersion)
				_, currentErr := parseSemver(effectiveCurrent)
				if targetErr == nil && currentErr != nil {
					// Proceed to applied.Version deduplication check below.
				} else if targetIsSnap && currentErr == nil {
					if targetSnapTime, ok := parseSnapshotTime(intent.TargetVersion); ok && !currentBuildTime.IsZero() {
						if !targetSnapTime.After(currentBuildTime) && !allowDowngrade {
							return false, fmt.Errorf("refusing to downgrade from %s (built %s) to older snapshot %s without --allow-downgrade", effectiveCurrent, currentBuildTime.UTC().Format(time.RFC3339), intent.TargetVersion)
						}
						// Newer snapshot (or explicit --allow-downgrade) proceeds to applied.Version check.
					} else if !allowDowngrade {
						return false, fmt.Errorf("cannot verify monotonic upgrade from %q to %q: %w (pass --allow-downgrade to override)", effectiveCurrent, intent.TargetVersion, err)
					}
				} else if !allowDowngrade {
					return false, fmt.Errorf("cannot verify monotonic upgrade from %q to %q: %w (pass --allow-downgrade to override)", effectiveCurrent, intent.TargetVersion, err)
				}
			}
		} else {
			if cmp == 0 {
				return true, nil
			}
			if cmp < 0 && !allowDowngrade {
				return false, fmt.Errorf("refusing to downgrade from %s to %s without --allow-downgrade", effectiveCurrent, intent.TargetVersion)
			}
		}
	}
	if applied != nil && applied.Version != "" && normalizeUpgradeVersion(applied.Version) == normalizeUpgradeVersion(intent.TargetVersion) {
		return true, nil
	}
	return false, nil
}
