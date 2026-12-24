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

// leastScripts is nine tenths of the shell scripts under scripts/. A check that
// sees fewer has missed a part of them.
const leastScripts = 27

var shellShebang = regexp.MustCompile(`^#!.*\b(ba|da|k|z)?sh\b`)

// eachScript calls visit with every file under dir, by path, and tells whether
// it is a shell script by name or by shebang. It fails when there are fewer
// than least.
func eachScript(tb testing.TB, dir string, least int, visit func(rel, body string, mode os.FileMode, shell bool)) {
	tb.Helper()

	seen := 0
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil {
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
		shell := strings.HasSuffix(name, ".sh") || shellShebang.Match(body)
		if shell {
			seen++
		}
		visit(filepath.ToSlash(rel), string(body), info.Mode(), shell)
		return nil
	})
	if err != nil {
		tb.Fatalf("walk %s: %v", dir, err)
	}
	if seen < least {
		tb.Fatalf("%d shell scripts under %s, want at least %d: the walk is broken, not the tree", seen, dir, least)
	}
}

// commandLines returns the lines of a script that are neither blank nor a
// comment.
func commandLines(body string) string {
	var code strings.Builder
	for line := range strings.Lines(body) {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			code.WriteString(line)
		}
	}
	return code.String()
}

// scriptsWithoutLibrary returns the shell scripts under dir that do not start
// with scriptPrologue, and the executable files that are no shell script.
func scriptsWithoutLibrary(tb testing.TB, dir string, least int) []string {
	tb.Helper()

	var found []string
	eachScript(tb, dir, least, func(rel, body string, mode os.FileMode, shell bool) {
		switch {
		case rel == "lib.sh":
		case !shell && mode&0o111 != 0,
			shell && !strings.HasPrefix(commandLines(body), scriptPrologue):
			found = append(found, rel)
		}
	})
	return found
}

// TestScriptsSourceTheLibraryFirst pins that every script reads scripts/lib.sh
// before it does anything else: the library stops a bash that is too old, and
// only a script that has done nothing yet can stop cleanly.
func TestScriptsSourceTheLibraryFirst(t *testing.T) {
	t.Parallel()

	if found := scriptsWithoutLibrary(t, filepath.Join(repoRoot(t), "scripts"), leastScripts); len(found) > 0 {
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
	if got := scriptsWithoutLibrary(t, dir, 6); !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}
