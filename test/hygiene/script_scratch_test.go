package hygiene_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	sharedScratch = regexp.MustCompile(`/tmp\b|\bTMPDIR\b`)
	scratchCall   = regexp.MustCompile(`\bmktemp\b`)
	// scratchDir is the one accepted form: a new directory, removed on exit by
	// the line after it.
	scratchDir = regexp.MustCompile(`(?m)^(\w+)="\$\(mktemp -d\)"\ntrap 'rm -rf "\$(\w+)"' EXIT$`)
)

// scriptsSharingScratch returns the shell scripts under dir that name a path in
// the shared temporary directory, or create a temporary file in another way
// than scratchDir.
func scriptsSharingScratch(tb testing.TB, dir string, least int) []string {
	tb.Helper()

	var found []string
	eachScript(tb, dir, least, func(rel, body string, _ os.FileMode, shell bool) {
		if !shell {
			return
		}
		code := commandLines(body)
		own := 0
		for _, m := range scratchDir.FindAllStringSubmatch(code, -1) {
			if m[1] == m[2] {
				own++
			}
		}
		if sharedScratch.MatchString(code) || own > 1 || len(scratchCall.FindAllString(code, -1)) != own {
			found = append(found, rel)
		}
	})
	return found
}

// TestScriptsKeepTheirScratchFilesApart pins that a script writes its scratch
// files into a directory of its own run: under a fixed name, two runs on one
// machine read each other's.
func TestScriptsKeepTheirScratchFilesApart(t *testing.T) {
	t.Parallel()

	if found := scriptsSharingScratch(t, filepath.Join(repoRoot(t), "scripts"), leastScripts); len(found) > 0 {
		t.Errorf("scratch files outside one `mktemp -d` directory that a trap removes on exit: %v", found)
	}
}

// TestScratchCheckSeesEveryForm pins which scripts the check above reports.
func TestScratchCheckSeesEveryForm(t *testing.T) {
	t.Parallel()

	const own = "work=\"$(mktemp -d)\"\ntrap 'rm -rf \"$work\"' EXIT\n"
	dir := t.TempDir()
	for name, body := range map[string]string{
		"own.sh":          own + "date > \"$work/now\"\n",
		"none.sh":         "# not in /tmp\ndate\n",
		"fixed.sh":        "date > /tmp/now\n",
		"fallback.sh":     "date > \"${TMPDIR:-/tmp}/now\"\n",
		"file.sh":         "work=\"$(mktemp)\"\n",
		"kept.sh":         "work=\"$(mktemp -d)\"\n",
		"other-trap.sh":   "work=\"$(mktemp -d)\"\ntrap 'rm -rf \"$rest\"' EXIT\n",
		"second-trap.sh":  own + strings.ReplaceAll(own, "work", "rest"),
		"second-file.sh":  own + "rest=\"$(mktemp)\"\n",
		"nested/fixed.sh": "date > /tmp/now\n",
	} {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatalf("create the directory of %s: %v", name, err)
		}
		if err := os.WriteFile(target, []byte("#!/usr/bin/env bash\n"+body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	want := []string{
		"fallback.sh", "file.sh", "fixed.sh", "kept.sh", "nested/fixed.sh",
		"other-trap.sh", "second-file.sh", "second-trap.sh",
	}
	if got := scriptsSharingScratch(t, dir, 10); !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}

// TestLicenseScansRunSideBySide runs the script in two trees that share a
// temporary directory, each held in its first scan until the other is there,
// and pins that each index lists the rows of its own scanner only.
func TestLicenseScansRunSideBySide(t *testing.T) {
	t.Parallel()

	shared := t.TempDir()
	names := []string{"left", "right"}
	trees := map[string]string{}
	runs := map[string]*exec.Cmd{}
	output := map[string]*strings.Builder{}
	for i, name := range names {
		tree, bin := t.TempDir(), t.TempDir()
		scriptTree(t, tree, false, nil)
		goStub := `#!/bin/sh
[ "$1" = run ] || exit 0
: > '` + shared + `/` + name + `.started'
n=0
while [ ! -e '` + shared + `/` + names[1-i] + `.started' ]; do
  n=$((n + 1)); [ "$n" -lt 600 ] || exit 1
  sleep 0.1
done
echo example.test/` + name + `,https://example.test/LICENSE,MIT
`
		if err := os.WriteFile(filepath.Join(bin, "go"), []byte(goStub), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable.
			t.Fatalf("write the stand-in go command: %v", err)
		}
		cmd := exec.CommandContext(t.Context(), filepath.Join(tree, "scripts", "licenses.sh")) //nolint:gosec // a script of this repository.
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "TMPDIR="+shared)
		out := &strings.Builder{}
		cmd.Stdout, cmd.Stderr = out, out
		trees[name], runs[name], output[name] = tree, cmd, out
	}
	for _, name := range names {
		if err := runs[name].Start(); err != nil {
			t.Fatalf("start the %s run: %v", name, err)
		}
	}
	for _, name := range names {
		if err := runs[name].Wait(); err != nil {
			t.Errorf("the %s run: %v\n%s", name, err, output[name])
		}
	}
	for i, name := range names {
		index, err := os.ReadFile(filepath.Join(trees[name], "THIRD_PARTY.md"))
		if err != nil {
			t.Fatalf("read the %s index: %v", name, err)
		}
		if body := string(index); !strings.Contains(body, "`example.test/"+name+"`") || strings.Contains(body, "example.test/"+names[1-i]) {
			t.Errorf("the %s index does not list its own rows only:\n%s", name, body)
		}
	}
	left, err := filepath.Glob(filepath.Join(shared, "*"))
	if err != nil || len(left) != len(names) {
		t.Errorf("the runs left files behind: %v (%v)", left, err)
	}
}
