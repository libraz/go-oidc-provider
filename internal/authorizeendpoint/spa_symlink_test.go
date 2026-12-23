//nolint:testpackage // white-box: safeFS is unexported.
package authorizeendpoint

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestSafeFS_OpenRejectsSymlinkedDirectoryEscapes pins that containment
// and the no-listing rule hold for the resolved path, not only when the
// last segment itself is a symlink to a file.
func TestSafeFS_OpenRejectsSymlinkedDirectoryEscapes(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows; covered by Linux/macOS CI")
	}
	root, outside := t.TempDir(), t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret.txt"), "leaked")
	mustWrite(t, filepath.Join(root, "assets", "real", "main.js"), "ok")
	mustWrite(t, filepath.Join(root, ".git", "config"), "[user]")
	for link, target := range map[string]string{
		"out":     outside,
		"inside":  filepath.Join(root, "assets", "real"),
		"dotted":  filepath.Join(root, ".git"),
		"dotfile": filepath.Join(root, ".git", "config"),
	} {
		if err := os.Symlink(target, filepath.Join(root, "assets", link)); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
	}
	for name, path := range map[string]string{
		"file_through_escaping_directory": "/assets/out/secret.txt",
		"link_to_contained_directory":     "/assets/inside",
		"file_through_dot_directory":      "/assets/dotted/config",
		"link_to_dotfile":                 "/assets/dotfile",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, err := safeFS{root: root}.Open(path)
			if err == nil {
				_ = f.Close()
			}
			if !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Open(%q) err = %v, want fs.ErrNotExist", path, err)
			}
		})
	}
	f, err := safeFS{root: root}.Open("/assets/inside/main.js")
	if err != nil {
		t.Fatalf("a contained file behind a contained directory link must open: %v", err)
	}
	_ = f.Close()
}
