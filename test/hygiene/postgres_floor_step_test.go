package hygiene_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	postgresTestDir = "op/storeadapter/sql"
	// postgresImageVar names the server image every PostgreSQL test boots.
	postgresImageVar = "postgresImage"
)

// TestPostgresFloorStepSelectsEveryPostgresTest pins that the CI step for the
// oldest supported PostgreSQL, which selects tests by name, selects every test
// that starts a PostgreSQL server.
func TestPostgresFloorStepSelectsEveryPostgresTest(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml")) //nolint:gosec // fixed path under the repository.
	if err != nil {
		t.Fatalf("read the CI workflow: %v", err)
	}
	_, step, found := strings.Cut(string(raw), "CONTRACT_POSTGRES_IMAGE:")
	if !found {
		t.Fatal("no CI step sets CONTRACT_POSTGRES_IMAGE")
	}
	step, _, _ = strings.Cut(step, "\n      - name:")
	run := regexp.MustCompile(`-run '([^']+)'`).FindStringSubmatch(step)
	if run == nil {
		t.Fatal("the CI step that sets CONTRACT_POSTGRES_IMAGE has no -run pattern")
	}
	selected := regexp.MustCompile(run[1])

	tests := testsReaching(t, filepath.Join(root, postgresTestDir), postgresImageVar)
	if len(tests) < 20 {
		t.Fatalf("found %d tests that start PostgreSQL, want at least 20; the extraction is broken rather than the source", len(tests))
	}
	for _, name := range tests {
		if !selected.MatchString(name) {
			t.Errorf("%s starts PostgreSQL, but the CI step on the oldest version selects only -run '%s'", name, run[1])
		}
	}
}

// testsReaching returns the test functions of the package in dir that use the
// identifier target, directly or through other functions of its test files.
func testsReaching(tb testing.TB, dir, target string) []string {
	tb.Helper()

	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		tb.Fatalf("list the tests of %s: %v", dir, err)
	}
	uses := map[string]map[string]bool{}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			tb.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if uses[fn.Name.Name] == nil {
				uses[fn.Name.Name] = map[string]bool{}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					uses[fn.Name.Name][id.Name] = true
				}
				return true
			})
		}
	}

	reaching := map[string]bool{}
	for queue := []string{target}; len(queue) > 0; queue = queue[1:] {
		for fn, used := range uses {
			if used[queue[0]] && !reaching[fn] {
				reaching[fn] = true
				queue = append(queue, fn)
			}
		}
	}
	var tests []string
	for _, fn := range slices.Sorted(maps.Keys(reaching)) {
		if strings.HasPrefix(fn, "Test") {
			tests = append(tests, fn)
		}
	}
	return tests
}
