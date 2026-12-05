package clientcore

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPluginAuthorizationMetadataDetectsReplacementAndAncestorChanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	checked := pluginAuthorizationPaths([]string{path})
	first, ok := pluginAuthorizationMetadata(checked)
	if !ok {
		t.Fatal("initial metadata not available")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(replacement, time.Now(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	second, ok := pluginAuthorizationMetadata(checked)
	if !ok || slices.Equal(first, second) {
		t.Fatal("replacement with same size and mtime was missed")
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	third, ok := pluginAuthorizationMetadata(checked)
	if !ok || slices.Equal(second, third) {
		t.Fatal("ancestor permission change was missed")
	}
}
