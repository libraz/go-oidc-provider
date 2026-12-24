package hygiene_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runTestScript runs a script under scripts/ against a stand-in go command
// whose `go test` fails in the directories whose base name is in failIn and
// otherwise names one fuzz target. It returns how many directories the
// stand-in ran tests in, the output and whether the script exited zero.
func runTestScript(tb testing.TB, script string, failIn ...string) (dirs int, out string, ok bool) {
	tb.Helper()

	root, bin := repoRoot(tb), tb.TempDir()
	record := filepath.Join(bin, "runs")
	goStub := `#!/bin/sh
[ "$1" = list ] && echo example.test/pkg
[ "$1" = test ] || exit 0
pwd -P >> '` + record + `'
case " ` + strings.Join(failIn, " ") + ` " in *" $(basename "$PWD") "*) exit 1 ;; esac
echo FuzzTarget
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(goStub), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable.
		tb.Fatalf("write the stand-in go command: %v", err)
	}
	cmd := exec.CommandContext(tb.Context(), filepath.Join(root, "scripts", script)) //nolint:gosec // fixed path under the repository.
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	raw, runErr := cmd.CombinedOutput()

	recorded, err := os.ReadFile(record) //nolint:gosec // a path this test created.
	if err != nil {
		tb.Fatalf("%s never ran a test: %v\n%s", script, err, raw)
	}
	visited := strings.Fields(string(recorded))
	slices.Sort(visited)
	return len(slices.Compact(visited)), string(raw), runErr == nil
}

// TestTestScriptsReportEveryFailingModule pins that a failing test fails the
// script without hiding the modules after it.
func TestTestScriptsReportEveryFailingModule(t *testing.T) {
	t.Parallel()

	for script, failing := range map[string][]string{
		"fuzz.sh":           {"op/storeadapter/sql", "cmd/op-demo"},
		"test.sh":           {"op/storeadapter/sql", "cmd/op-demo"},
		"test_tools.sh":     {"tools/reachtool", "tools/gatetool"},
		"test_contracts.sh": {"op/storeadapter/sql", "op/storeadapter/redis"},
	} {
		t.Run(script, func(t *testing.T) {
			t.Parallel()

			clean, out, ok := runTestScript(t, script)
			if !ok {
				t.Fatalf("the script failed although every test passed:\n%s", out)
			}
			names := make([]string, 0, len(failing))
			for _, mod := range failing {
				names = append(names, filepath.Base(mod))
			}
			dirs, out, ok := runTestScript(t, script, names...)
			if ok {
				t.Error("the script passed with failing tests in two modules")
			}
			if dirs != clean {
				t.Errorf("go test ran in %d directories with failures, in %d without", dirs, clean)
			}
			_, summary, _ := strings.Cut(out, " failed ")
			for _, mod := range failing {
				if !strings.Contains(summary, mod) {
					t.Errorf("the closing summary does not name %s:\n%s", mod, out)
				}
			}
		})
	}
}

// TestAdapterScriptsResolveTheRootModuleFromTheCheckout pins that a script
// which works on the storage adapters without a go.work brings its own.
func TestAdapterScriptsResolveTheRootModuleFromTheCheckout(t *testing.T) {
	for _, script := range []string{"licenses.sh", "test_contracts.sh"} {
		t.Run(script, func(t *testing.T) {
			t.Setenv("GOWORK", "")
			t.Setenv(stubNeedsWorkspaceEnv, "1")
			dir := t.TempDir()
			scriptTree(t, dir, false, nil)
			runs, out, ok := runGoScript(t, dir, script)
			if !ok || len(runs["op/storeadapter/sql"]) == 0 {
				t.Errorf("passed = %t, want the SQL adapter handled in a workspace:\n%s", ok, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "go.work")); !os.IsNotExist(err) {
				t.Errorf("the script left a go.work in the repository: %v", err)
			}
		})
	}
}

// TestContractScriptTakesATimeLimit pins the time limit of each contract suite
// and the variable that replaces it.
func TestContractScriptTakesATimeLimit(t *testing.T) {
	for limit, want := range map[string][]string{
		"":    {"30m", "5m", "30m", "30m"},
		"90m": {"90m", "90m", "90m", "90m"},
	} {
		t.Run("limit "+limit, func(t *testing.T) {
			t.Setenv("CONTRACT_TEST_TIMEOUT", limit)
			dir := t.TempDir()
			scriptTree(t, dir, false, nil)
			runs, out, ok := runGoScript(t, dir, "test_contracts.sh")
			if !ok {
				t.Fatalf("the script failed although every suite passed:\n%s", out)
			}
			var got []string
			for _, mod := range []string{"op/storeadapter/sql", "op/storeadapter/redis", "op/storeadapter/dynamodb"} {
				for _, args := range runs[mod] {
					_, rest, found := strings.Cut(args, "-timeout=")
					if value, _, _ := strings.Cut(rest, " "); found {
						got = append(got, value)
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("time limits = %v, want %v", got, want)
			}
		})
	}
}

// TestVetFailsWithoutGit pins that a tree git cannot read fails the script.
// The build tags come from git, and an analyser passes over a file whose tag
// it is not given.
func TestVetFailsWithoutGit(t *testing.T) {
	t.Parallel()

	root, bin := repoRoot(t), t.TempDir()
	for name, script := range map[string]string{
		"git": "#!/bin/sh\necho 'fatal: not a git repository' >&2\nexit 128\n",
		"go":  "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil { //nolint:gosec // the stand-in has to be executable.
			t.Fatalf("write the stand-in %s: %v", name, err)
		}
	}
	cmd := exec.CommandContext(t.Context(), filepath.Join(root, "scripts", "vet.sh")) //nolint:gosec // fixed path under the repository.
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "with git") {
		t.Errorf("error = %v, want a failure that names git:\n%s", err, out)
	}
}
