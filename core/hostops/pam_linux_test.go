//go:build linux

package hostops

import "testing"

func TestValidKomariHostPAMProfile(t *testing.T) {
	if !ValidKomariHostPAMProfile(KomariHostPAMProfile) {
		t.Fatal("default KomariHostPAMProfile must be valid")
	}
	altComment := "# Komari host: fresh local root password and account validity\nauth required pam_unix.so\naccount required pam_unix.so\n"
	if !ValidKomariHostPAMProfile(altComment) {
		t.Fatal("comment-only difference must still validate")
	}
	badExtra := KomariHostPAMProfile + "auth sufficient pam_permit.so\n"
	if ValidKomariHostPAMProfile(badExtra) {
		t.Fatal("extra PAM rule must be rejected")
	}
	badOrder := "account required pam_unix.so\nauth required pam_unix.so\n"
	if ValidKomariHostPAMProfile(badOrder) {
		t.Fatal("reordered PAM rules must be rejected")
	}
	badMissing := "auth required pam_unix.so\n"
	if ValidKomariHostPAMProfile(badMissing) {
		t.Fatal("incomplete PAM profile must be rejected")
	}
}

func TestIsShadowPasswordLockedHostops(t *testing.T) {
	if !IsShadowPasswordLocked("root:!:19800:0:99999:7:::\n", "root") {
		t.Fatal("locked root hash must return true")
	}
	if IsShadowPasswordLocked("root:$y$j9T$abc:19800:0:99999:7:::\n", "root") {
		t.Fatal("unlocked root hash must return false")
	}
}
