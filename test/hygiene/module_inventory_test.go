package hygiene_test

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// uninventoried are the modules no script visits. tools/ holds blank imports
// of commands only.
var uninventoried = []string{"tools"}

// moduleInventory returns the module directories scripts/lib.sh names for the
// tree at root, relative to it.
func moduleInventory(tb testing.TB, root string) []string {
	tb.Helper()

	cmd := exec.CommandContext(tb.Context(), "bash", "-c", //nolint:gosec // fixed command; root is a path this package chose.
		`source "$1/scripts/lib.sh"; { public_modules; tool_modules; } | while IFS=$'\t' read -r mod _; do mod="${mod#"$REPO_ROOT"}"; echo "${mod#/}"; done`, "bash", root)
	out, err := cmd.Output()
	if err != nil {
		tb.Fatalf("list the inventory: %v", err)
	}
	var dirs []string
	for line := range strings.Lines(string(out)) {
		dirs = append(dirs, path.Clean(strings.TrimSpace(line)))
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// scriptTree copies scripts/ and the tool pins into a tree of its own, gives
// every module of the inventory a go.mod, and writes files into it. The tree
// is a git repository when repository is set.
func scriptTree(tb testing.TB, dir string, repository bool, files map[string]string) {
	tb.Helper()

	root := repoRoot(tb)
	write := func(name, body string, mode os.FileMode) {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			tb.Fatalf("create the directory of %s: %v", name, err)
		}
		if err := os.WriteFile(target, []byte(body), mode); err != nil { //nolint:gosec // a path under a directory this test created.
			tb.Fatalf("write %s: %v", name, err)
		}
	}
	scripts, err := filepath.Glob(filepath.Join(root, "scripts", "*.sh"))
	if err != nil || len(scripts) == 0 {
		tb.Fatalf("list the scripts: %v, found %d", err, len(scripts))
	}
	for _, name := range append(scripts, filepath.Join(root, "tools", "go.mod"), filepath.Join(root, "tools", "tools.go")) {
		body, err := os.ReadFile(name) //nolint:gosec // a path under the repository.
		if err != nil {
			tb.Fatalf("read %s: %v", name, err)
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			tb.Fatalf("relativise %s: %v", name, err)
		}
		write(filepath.ToSlash(rel), string(body), 0o700)
	}
	for _, mod := range moduleInventory(tb, root) {
		write(path.Join(mod, "go.mod"), "module example.test/"+mod+"\n", 0o600)
	}
	for name, body := range files {
		write(name, body, 0o600)
	}
	if repository {
		gitInit(tb, dir)
	}
}

func gitInit(tb testing.TB, dir string) {
	tb.Helper()

	cmd := exec.CommandContext(tb.Context(), "git", "init", "-q", dir) //nolint:gosec // a directory this test created.
	if out, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("git init: %v\n%s", err, out)
	}
}

// TestInventoryNamesEveryModule pins that the inventory the scripts iterate
// and the go.mod files in the tree are the same set. A module it leaves out is
// neither linted nor tested, and no run says so.
func TestInventoryNamesEveryModule(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	inventory := moduleInventory(t, root)
	for _, mod := range inventory {
		if !declaresModule(root, mod) {
			t.Errorf("the inventory names %s, which has no go.mod", mod)
		}
	}
	for _, dir := range nestedModuleDirs(t, root) {
		mod := filepath.ToSlash(dir)
		if strings.HasPrefix(mod, ".claude/") || slices.Contains(uninventoried, mod) {
			continue
		}
		if !slices.Contains(inventory, mod) {
			t.Errorf("%s has a go.mod but scripts/lib.sh does not name it", mod)
		}
	}
}

// TestInventoryKeepsAMissingModule pins that a module whose go.mod is gone
// stays in the inventory, so that the scripts fail on it.
func TestInventoryKeepsAMissingModule(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptTree(t, dir, false, nil)
	want := moduleInventory(t, dir)
	for _, mod := range []string{"op/storeadapter/sql", "examples/internal/rpkit", "tools/gatetool"} {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(mod), "go.mod")); err != nil {
			t.Fatalf("remove the go.mod of %s: %v", mod, err)
		}
	}
	if got := moduleInventory(t, dir); !slices.Equal(got, want) {
		t.Errorf("inventory without three go.mod files = %v, want %v", got, want)
	}
}

// TestAnalysersReadTaggedToolFiles pins that vet and lint name the build tags
// of a module under tools/.
func TestAnalysersReadTaggedToolFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptTree(t, dir, true, map[string]string{"tools/gatetool/slow.go": "//go:build slow\n\npackage main\n"})

	runs, out, ok := runLintScript(t, dir)
	if !ok || !slices.ContainsFunc(runs, func(r lintRun) bool {
		return r.dir == "tools/gatetool" && slices.Contains(r.tags, "slow")
	}) {
		t.Errorf("lint.sh passed = %t with runs %v, want one of tools/gatetool with the tag slow:\n%s", ok, runs, out)
	}
	goRuns, out, ok := runGoScript(t, dir, "vet.sh")
	if !ok || !slices.ContainsFunc(goRuns["tools/gatetool"], func(args string) bool {
		return strings.HasPrefix(args, "vet ") && strings.Contains(args, "-tags=slow ")
	}) {
		t.Errorf("vet.sh passed = %t with %q in tools/gatetool, want the tag slow:\n%s", ok, goRuns["tools/gatetool"], out)
	}
}

// TestScriptsRefuseATreeInsideAnotherRepository pins that a script stops when
// git answers for a repository around the tree. One that ignores the tree
// lists none of its files, and their build tags would go unread.
func TestScriptsRefuseATreeInsideAnotherRepository(t *testing.T) {
	t.Parallel()

	outer := t.TempDir()
	gitInit(t, outer)
	if err := os.WriteFile(filepath.Join(outer, ".gitignore"), []byte("inner/\n"), 0o600); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	dir := filepath.Join(outer, "inner")
	scriptTree(t, dir, false, nil)
	for _, script := range []string{"vet.sh", "fuzz.sh"} {
		if _, out, ok := runGoScript(t, dir, script); ok || !strings.Contains(out, "not the top level") {
			t.Errorf("%s passed = %t, want a failure that names the repository around the tree:\n%s", script, ok, out)
		}
	}
}

// TestFuzzRunsWithEveryBuildTag pins that the fuzz run names every build tag
// the files of a module carry, tool modules included.
func TestFuzzRunsWithEveryBuildTag(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	goRuns, out, ok := runGoScript(t, root, "fuzz.sh")
	if !ok {
		t.Fatalf("the script failed although every run passed:\n%s", out)
	}
	for mod, tags := range moduleTags(t, root) {
		if slices.Contains(uninventoried, mod) {
			continue
		}
		listed := slices.IndexFunc(goRuns[mod], func(args string) bool { return strings.HasPrefix(args, "test ") && strings.Contains(args, "-list") })
		if listed < 0 {
			t.Errorf("no fuzz target of %s was listed", mod)
			continue
		}
		_, list, _ := strings.Cut(goRuns[mod][listed], "-tags=")
		list, _, _ = strings.Cut(list, " ")
		for _, tag := range tags {
			if !slices.Contains(strings.Split(list, ","), tag) {
				t.Errorf("%s has files tagged %q, fuzz targets listed with %q only", mod, tag, goRuns[mod][listed])
			}
		}
	}
}

// TestFuzzReportsAModuleWithoutPackages pins that a module in which no package
// is found fails the run: `go list` warns about that and exits zero.
func TestFuzzReportsAModuleWithoutPackages(t *testing.T) {
	t.Parallel()

	_, out, ok := runGoScript(t, repoRoot(t), "fuzz.sh", "redis")
	if _, summary, _ := strings.Cut(out, " failed "); ok || !strings.Contains(summary, "op/storeadapter/redis") {
		t.Errorf("passed = %t, want a failure that names op/storeadapter/redis:\n%s", ok, out)
	}
}

// stubNeedsWorkspaceEnv names the variable that, when set, makes the stand-in
// go command of [runGoScript] refuse to run anything without a GOWORK.
const stubNeedsWorkspaceEnv = "HYGIENE_STUB_NEEDS_WORKSPACE"

// runGoScript runs a script of the tree at root against a stand-in go command
// that names one package, one fuzz target and one license, and none of them in
// the directories whose base name is in empty. It returns the arguments the command got, by
// module directory, the output and whether the script exited zero.
func runGoScript(tb testing.TB, root, script string, empty ...string) (runs map[string][]string, out string, ok bool) {
	tb.Helper()

	bin := tb.TempDir()
	record := filepath.Join(bin, "runs")
	goStub := `#!/bin/sh
printf '%s\t%s\n' "$(pwd -P)" "$*" >> '` + record + `'
case "$1" in
run | test) [ -z "$` + stubNeedsWorkspaceEnv + `" ] || [ -n "$GOWORK" ] || { echo "no workspace for $PWD" >&2; exit 1; } ;;
esac
case "$1" in
list | run) case " ` + strings.Join(empty, " ") + ` " in *" $(basename "$PWD") "*) exit 0 ;; esac ;;
esac
case "$1" in
list) echo example.test/pkg ;;
run) echo example.test/pkg,https://example.test/LICENSE,MIT ;;
test) echo FuzzTarget ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(goStub), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable.
		tb.Fatalf("write the stand-in go command: %v", err)
	}
	cmd := exec.CommandContext(tb.Context(), filepath.Join(root, "scripts", script)) //nolint:gosec // a script of this repository.
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "TMPDIR="+bin)
	raw, runErr := cmd.CombinedOutput()

	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		tb.Fatalf("resolve %s: %v", root, err)
	}
	recorded, err := os.ReadFile(record) //nolint:gosec // a path this test created.
	if err != nil && !os.IsNotExist(err) {
		tb.Fatalf("read the recorded runs: %v", err)
	}
	runs = map[string][]string{}
	for line := range strings.Lines(string(recorded)) {
		dir, args, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		rel, err := filepath.Rel(realRoot, dir)
		if err != nil {
			tb.Fatalf("relativise %q: %v", dir, err)
		}
		rel = filepath.ToSlash(rel)
		runs[rel] = append(runs[rel], args)
	}
	return runs, string(raw), runErr == nil
}
