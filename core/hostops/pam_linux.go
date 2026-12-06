//go:build linux

package hostops

import "strings"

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
