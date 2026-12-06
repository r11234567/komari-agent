//go:build linux

package hostops

import (
	"os"
	"strings"
)

const KomariHostPAMPath = "/etc/pam.d/komari-host"

// KomariHostPAMProfile is the exact default PAM profile written by komari-host.
const KomariHostPAMProfile = "# Komari host: fresh local password and account validity\nauth required pam_unix.so\naccount required pam_unix.so\n"

// ValidKomariHostPAMProfile verifies that non-comment lines contain exactly the
// required pam_unix authenticate and account checks, so benign header comments
// remain compatible across installer/agent upgrades.
func ValidKomariHostPAMProfile(content string) bool {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	var effective []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		effective = append(effective, strings.Join(fields, " "))
	}
	return len(effective) == 2 &&
		effective[0] == "auth required pam_unix.so" &&
		effective[1] == "account required pam_unix.so"
}

// IsShadowPasswordLocked reports whether the named shadow entry has a locked or empty password hash.
func IsShadowPasswordLocked(shadowContent, account string) bool {
	prefix := account + ":"
	for _, line := range strings.Split(shadowContent, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			return true
		}
		hash := strings.TrimSpace(parts[1])
		return hash == "" || hash == "*" || strings.HasPrefix(hash, "!")
	}
	return true
}

// RootPasswordLocked reads /etc/shadow and reports whether root's password is
// locked and whether /etc/shadow could be observed (non-root daemons get known=false).
func RootPasswordLocked() (locked bool, known bool) {
	raw, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return false, false
	}
	return IsShadowPasswordLocked(string(raw), "root"), true
}

// IsRootPasswordLocked reports whether /etc/shadow shows root's password is locked.
// When /etc/shadow is unreadable it fails closed (returns false, requiring PAM).
func IsRootPasswordLocked() bool {
	locked, known := RootPasswordLocked()
	return known && locked
}
