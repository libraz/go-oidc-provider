package hygiene_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// linterPin matches the golangci-lint version tools/go.mod requires.
var linterPin = regexp.MustCompile(`(?m)^\s*github\.com/golangci/golangci-lint/v2 (v\S+)`)

// buildTag matches a //go:build line that names a single tag.
var buildTag = regexp.MustCompile(`(?m)^//go:build (\w+)$`)

// lintRun is one start of the linter by scripts/lint.sh.
type lintRun struct {
	dir  string
	tags []string
}

// runLintScript runs the scripts/lint.sh of the tree at root against a stand-in linter that records
// where and with which build tags it is started, and reports a finding in the
// directories whose base name is in failIn. Another linter always holds the
// machine-wide lock, so the stand-in gives up unless it is told to wait. It
// returns the runs, the output and whether the script exited zero.
func runLintScript(tb testing.TB, root string, failIn ...string) (runs []lintRun, out string, ok bool) {
	tb.Helper()

	bin := tb.TempDir()
	gomod, err := os.ReadFile(filepath.Join(root, "tools", "go.mod")) //nolint:gosec // fixed path under the repository.
	if err != nil {
		tb.Fatalf("read the tool pins: %v", err)
	}
	pin := linterPin.FindSubmatch(gomod)
	if pin == nil {
		tb.Fatal("tools/go.mod does not require golangci-lint")
	}
	record := filepath.Join(bin, "runs")
	linter := `#!/bin/sh
[ "$1" = run ] || exit 0
tags= waits=
for arg; do case "$arg" in
--build-tags=*) tags="${arg#--build-tags=}" ;;
--allow-serial-runners) waits=1 ;;
esac; done
printf '%s\t%s\n' "$(pwd -P)" "$tags" >> '` + record + `'
case " ` + strings.Join(failIn, " ") + ` " in *" $(basename "$PWD") "*) exit 1 ;; esac
[ -n "$waits" ] || { echo 'parallel golangci-lint is running'; exit 3; }
`
	goStub := "#!/bin/sh\n[ \"$1\" = version ] && echo 'mod github.com/golangci/golangci-lint/v2 " + string(pin[1]) + "' || echo '" + bin + "'\n"
	for name, script := range map[string]string{"golangci-lint": linter, "go": goStub} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable.
			tb.Fatalf("write the stand-in %s: %v", name, err)
		}
	}
	cmd := exec.CommandContext(tb.Context(), filepath.Join(root, "scripts", "lint.sh")) //nolint:gosec // fixed path under the repository.
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	raw, runErr := cmd.CombinedOutput()

	recorded, err := os.ReadFile(record) //nolint:gosec // a path this test created.
	if err != nil {
		tb.Fatalf("the script never started the linter: %v\n%s", err, raw)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		tb.Fatalf("resolve %s: %v", root, err)
	}
	for line := range strings.Lines(string(recorded)) {
		dir, tags, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		rel, err := filepath.Rel(realRoot, dir)
		if err != nil {
			tb.Fatalf("relativise %q: %v", dir, err)
		}
		run := lintRun{dir: filepath.ToSlash(rel)}
		if tags != "" {
			run.tags = strings.Split(tags, ",")
		}
		runs = append(runs, run)
	}
	return runs, string(raw), runErr == nil
}

// moduleTags returns the build tags the Go files of each module carry, keyed
// by the module directory relative to root.
func moduleTags(tb testing.TB, root string) map[string][]string {
	tb.Helper()

	dirs := nestedModuleDirs(tb, root)
	tags := map[string][]string{".": nil}
	for _, dir := range dirs {
		tags[filepath.ToSlash(dir)] = nil
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			if skippedDirs[d.Name()] || d.Name() == ".claude" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		body, err := os.ReadFile(path) //nolint:gosec // path comes from a walk of the repository.
		if err != nil {
			return err
		}
		tag := buildTag.FindSubmatch(body)
		if tag == nil {
			return nil
		}
		mod, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		mod = filepath.ToSlash(mod)
		for mod != "." {
			if _, isModule := tags[mod]; isModule {
				break
			}
			mod = filepath.ToSlash(filepath.Dir(mod))
		}
		if !slices.Contains(tags[mod], string(tag[1])) {
			tags[mod] = append(tags[mod], string(tag[1]))
		}
		return nil
	})
	if err != nil {
		tb.Fatalf("walk the repository: %v", err)
	}
	return tags
}

// TestLintCoversEveryTaggedFile pins that the linter starts in every module
// with every build tag that module's files carry. A tagged file is left out
// of a run that does not name its tag, without a word.
func TestLintCoversEveryTaggedFile(t *testing.T) {
	t.Parallel()

	runs, out, ok := runLintScript(t, repoRoot(t))
	if !ok {
		t.Fatalf("the script failed although the linter reported nothing:\n%s", out)
	}
	got := map[string][]string{}
	for _, run := range runs {
		got[run.dir] = append(got[run.dir], run.tags...)
	}
	for mod, tags := range moduleTags(t, repoRoot(t)) {
		if mod == "tools" { // Blank imports of commands only.
			continue
		}
		if _, linted := got[mod]; !linted {
			t.Errorf("module %s is not linted", mod)
			continue
		}
		for _, tag := range tags {
			if !slices.Contains(got[mod], tag) {
				t.Errorf("module %s has files tagged %q, linted with tags %v only", mod, tag, got[mod])
			}
		}
	}
}

// TestLintReportsEveryFailingModule pins that a finding fails the script
// without hiding the modules after it.
func TestLintReportsEveryFailingModule(t *testing.T) {
	t.Parallel()

	clean, _, _ := runLintScript(t, repoRoot(t))
	runs, out, ok := runLintScript(t, repoRoot(t), "sql", "reachtool")
	if ok {
		t.Error("the script passed with findings in two modules")
	}
	if len(runs) != len(clean) {
		t.Errorf("linter started %d times with findings, %d times without", len(runs), len(clean))
	}
	_, summary, _ := strings.Cut(out, "golangci-lint failed in")
	for _, mod := range []string{"op/storeadapter/sql", "tools/reachtool"} {
		if !strings.Contains(summary, mod) {
			t.Errorf("the closing summary does not name %s:\n%s", mod, out)
		}
	}
}

// TestLintPrintsEveryFinding pins that the configuration lifts the linter's
// output limits. A limited run drops the findings past the limit and names
// neither them nor their number.
func TestLintPrintsEveryFinding(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".golangci.yml"))
	if err != nil {
		t.Fatalf("read the linter configuration: %v", err)
	}
	_, issues, found := strings.Cut(string(raw), "\nissues:\n")
	if !found {
		t.Fatal(".golangci.yml has no issues section")
	}
	for _, key := range []string{"max-issues-per-linter: 0", "max-same-issues: 0", "uniq-by-line: false"} {
		if !strings.Contains(issues, "\n  "+key+"\n") && !strings.HasPrefix(issues, "  "+key+"\n") {
			t.Errorf(".golangci.yml does not set issues.%s", key)
		}
	}
}
