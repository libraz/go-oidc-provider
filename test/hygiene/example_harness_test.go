package hygiene_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryExampleHasAHarnessTest fails on a numbered example that neither
// verification harness boots. `make verify-examples` only compiles the
// examples, so one whose op.New refuses its configuration stays green there.
func TestEveryExampleHasAHarnessTest(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	var harness strings.Builder
	for _, dir := range []string{"apiverify", "browserverify"} {
		files, err := filepath.Glob(filepath.Join(root, "examples", "internal", dir, "*_test.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("list the %s tests: %d found, err = %v", dir, len(files), err)
		}
		for _, name := range files {
			body, err := os.ReadFile(name) //nolint:gosec // fixed tree under the repository.
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			harness.Write(body)
		}
	}

	examples, err := filepath.Glob(filepath.Join(root, "examples", "[0-9]*"))
	if err != nil || len(examples) < 46 {
		t.Fatalf("list the examples: %d found, want at least 46, err = %v", len(examples), err)
	}
	for _, dir := range examples {
		if name := filepath.Base(dir); !strings.Contains(harness.String(), `"../../`+name+`"`) {
			t.Errorf("examples/%s is booted by neither apiverify nor browserverify", name)
		}
	}
}
