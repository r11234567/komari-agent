package pluginprobe

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r11234567/komari-proto/pluginjob"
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
	if result, err := syncIPQAExportDirectory(source, target, nil); result.Archives != 1 || result.Skipped != 0 || err != nil {
		t.Fatalf("publish result = %+v, err = %v", result, err)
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
	if err := os.WriteFile(filepath.Join(v4, "2026-12-05_090001.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v4, "2026-12-05_090002.json"), bytes.Repeat([]byte{'a'}, pluginjob.MaxSnapshotBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(filepath.Dir(target), "next")
	var warnings int
	result, err := syncIPQAExportDirectory(source, next, func(string, error) { warnings++ })
	if err != nil || result.Archives != 1 || result.Skipped != 3 || warnings != 3 {
		t.Fatalf("partial source result = %+v, warnings = %d, err = %v", result, warnings, err)
	}
	entries, err := os.ReadDir(filepath.Join(next, "v4"))
	if err != nil || len(entries) != 1 || entries[0].Name() != archive {
		t.Fatalf("unexpected archived files: %v, %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(next, "alerts.log")); err != nil {
		t.Fatal(err)
	}

	if os.Geteuid() == 0 && os.Getenv("KOMARI_TEST_TRUSTED_TEMP") == "1" {
		if err := os.Remove(filepath.Join(v4, "2026-12-05_090000.json")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(v4, archive)); err != nil {
			t.Fatal(err)
		}
		if result, err := syncIPQAExportDirectory(source, target, nil); result.Archives != 0 || result.Skipped != 2 || err != nil {
			t.Fatalf("atomic update result = %+v, err = %v", result, err)
		}
		if _, err := os.Stat(filepath.Join(target, "v4", archive)); !os.IsNotExist(err) {
			t.Fatalf("old archive remains in active export: %v", err)
		}
	}
}

func TestListIPQAExportIgnoresTempFilesWhenCountingLimit(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("KOMARI_TEST_TRUSTED_TEMP") != "1" {
		t.Skip("requires root and KOMARI_TEST_TRUSTED_TEMP=1 for hostops.TrustedPath")
	}
	dir := t.TempDir()
	v4 := filepath.Join(dir, "v4")
	if err := os.Mkdir(v4, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v4, "2026-12-05_080500.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(v4, "tmp-"+string(rune('a'+i))+".tmp"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entries, err := listIPQAExport(root, 4, 2)
	if err != nil {
		t.Fatalf("listIPQAExport failed due to temp files: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
}

func TestListIPQAExportErrorsOnDirectoryEntryOverflow(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("KOMARI_TEST_TRUSTED_TEMP") != "1" {
		t.Skip("requires root and KOMARI_TEST_TRUSTED_TEMP=1 for hostops.TrustedPath")
	}
	dir := t.TempDir()
	v4 := filepath.Join(dir, "v4")
	if err := os.Mkdir(v4, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxIPQAExportDirEntries; i++ {
		if err := os.WriteFile(filepath.Join(v4, fmt.Sprintf("tmp-%04d.tmp", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v4, "2026-12-05_080500.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := listIPQAExport(root, 4, pluginjob.MaxIPQAArchiveFiles); err == nil || !strings.Contains(err.Error(), "too many entries") {
		t.Fatalf("expected directory overflow error, got %v", err)
	}
}
