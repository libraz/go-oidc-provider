package hygiene_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runTestScript runs a script under scripts/ against a stand-in go command
// whose `go test` fails in the directories whose base name is in failIn. It
// returns how many times the stand-in ran tests, the output and whether the
// script exited zero.
func runTestScript(tb testing.TB, script string, failIn ...string) (runs int, out string, ok bool) {
	tb.Helper()

	root, bin := repoRoot(tb), tb.TempDir()
	record := filepath.Join(bin, "runs")
	goStub := `#!/bin/sh
[ "$1" = test ] || exit 0
pwd -P >> '` + record + `'
case " ` + strings.Join(failIn, " ") + ` " in *" $(basename "$PWD") "*) exit 1 ;; esac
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
	return strings.Count(string(recorded), "\n"), string(raw), runErr == nil
}

// TestTestScriptsReportEveryFailingModule pins that a failing test fails the
// script without hiding the modules after it.
func TestTestScriptsReportEveryFailingModule(t *testing.T) {
	t.Parallel()

	for script, failing := range map[string][]string{
		"test.sh":       {"op/storeadapter/sql", "cmd/op-demo"},
		"test_tools.sh": {"tools/reachtool", "tools/gatetool"},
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
			runs, out, ok := runTestScript(t, script, names...)
			if ok {
				t.Error("the script passed with failing tests in two modules")
			}
			if runs != clean {
				t.Errorf("go test started %d times with failures, %d times without", runs, clean)
			}
			_, summary, _ := strings.Cut(out, "go test failed in")
			for _, mod := range failing {
				if !strings.Contains(summary, mod) {
					t.Errorf("the closing summary does not name %s:\n%s", mod, out)
				}
			}
		})
	}
}
