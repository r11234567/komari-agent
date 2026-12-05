package pluginprobe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIPQAExportPublishesBoundedFilesAndRejectsLinks(t *testing.T) {
	source := t.TempDir()
	v4 := filepath.Join(source, "v4")
	if err := os.Mkdir(v4, 0700); err != nil {
		t.Fatal(err)
	}
	const archive = "2026-12-05_080500.json"
	if err := os.WriteFile(filepath.Join(v4, archive), []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "alerts.log"), []byte("2026-12-05 08:05:00|ipv4|fixture\n"), 0644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "export")
	if count, err := syncIPQAExportDirectory(source, target); count != 1 || err != nil {
		t.Fatalf("publish count = %d, err = %v", count, err)
	}
	for path, mode := range map[string]os.FileMode{target: 0700, filepath.Join(target, "v4", archive): 0600, filepath.Join(target, "alerts.log"): 0600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("wrong export permissions: %s %v %v", path, info, err)
		}
	}
	if err := os.Symlink(filepath.Join(v4, archive), filepath.Join(v4, "2026-12-05_090000.json")); err != nil {
		t.Fatal(err)
	}
	rejected := filepath.Join(filepath.Dir(target), "rejected")
	if _, err := syncIPQAExportDirectory(source, rejected); err == nil {
		t.Fatal("export accepted a symlink")
	}
	if _, err := os.Stat(rejected); !os.IsNotExist(err) {
		t.Fatalf("partial export was published: %v", err)
	}
	if os.Geteuid() == 0 && os.Getenv("KOMARI_TEST_TRUSTED_TEMP") == "1" {
		if _, err := syncIPQAExportDirectory(source, target); err == nil {
			t.Fatal("invalid update replaced the existing export")
		}
		if err := os.Remove(filepath.Join(v4, "2026-12-05_090000.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(v4, archive)); err != nil {
			t.Fatal(err)
		}
		if count, err := syncIPQAExportDirectory(source, target); count != 0 || err != nil {
			t.Fatalf("atomic update count = %d, err = %v", count, err)
		}
		if _, err := os.Stat(filepath.Join(target, "v4", archive)); !os.IsNotExist(err) {
			t.Fatalf("old archive remains in active export: %v", err)
		}
	}
}
