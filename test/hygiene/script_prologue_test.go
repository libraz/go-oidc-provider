package hygiene_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// scriptPrologue is what every script starts with, comments and blank lines
// aside.
const scriptPrologue = `set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
`

var shellShebang = regexp.MustCompile(`^#!.*\b(ba|da|k|z)?sh\b`)

// scriptsWithoutLibrary returns the files under dir that are shell scripts, by
// name or by shebang, and do not start with scriptPrologue, and the executable
// files that are no shell script.
func scriptsWithoutLibrary(tb testing.TB, dir string) []string {
	tb.Helper()

	var found []string
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil || rel == "lib.sh" {
			return err
		}
		info, err := os.Stat(name)
		if err != nil {
			return err
		}
		body, err := os.ReadFile(name) //nolint:gosec // a path under the walked directory.
		if err != nil {
			return err
		}
		if !strings.HasSuffix(name, ".sh") && !shellShebang.Match(body) {
			if info.Mode()&0o111 != 0 {
				found = append(found, filepath.ToSlash(rel))
			}
			return nil
		}
		var code strings.Builder
		for line := range strings.Lines(string(body)) {
			if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				code.WriteString(line)
			}
		}
		if !strings.HasPrefix(code.String(), scriptPrologue) {
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		tb.Fatalf("walk %s: %v", dir, err)
	}
	return found
}

// TestScriptsSourceTheLibraryFirst pins that every script reads scripts/lib.sh
// before it does anything else: the library stops a bash that is too old, and
// only a script that has done nothing yet can stop cleanly.
func TestScriptsSourceTheLibraryFirst(t *testing.T) {
	t.Parallel()

	if found := scriptsWithoutLibrary(t, filepath.Join(repoRoot(t), "scripts")); len(found) > 0 {
		t.Errorf("under scripts/, not a shell script or not starting with the lines below: %v\n%s", found, scriptPrologue)
	}
}

// TestScriptPrologueCheckSeesEveryScript pins which files the check above
// reports.
func TestScriptPrologueCheckSeesEveryScript(t *testing.T) {
	t.Parallel()

	const bash = "#!/usr/bin/env bash\n"
	dir := t.TempDir()
	want := []string{"late.sh", "nested/bare.sh", "nested/lib.sh", "no-suffix", "tool.py"}
	for name, file := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"lib.sh":         {bash, 0o700},
		"good.sh":        {bash + "# What it does.\n" + scriptPrologue + "work\n", 0o700},
		"notes.md":       {"text\n", 0o600},
		"late.sh":        {bash + "work\n" + scriptPrologue, 0o700},
		"nested/bare.sh": {"work\n", 0o600},
		"nested/lib.sh":  {bash, 0o600},
		"no-suffix":      {"#!/bin/sh\nwork\n", 0o600},
		"tool.py":        {"#!/usr/bin/env python3\n", 0o700},
	} {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatalf("create the directory of %s: %v", name, err)
		}
		if err := os.WriteFile(target, []byte(file.body), file.mode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if got := scriptsWithoutLibrary(t, dir); !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}
