package hygiene_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestScriptsSourceTheLibraryFirst pins that every script reads scripts/lib.sh
// before it does anything else: the library stops a bash that is too old, and
// only a script that has done nothing yet can stop cleanly.
func TestScriptsSourceTheLibraryFirst(t *testing.T) {
	t.Parallel()

	const prologue = `set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
`
	scripts, err := filepath.Glob(filepath.Join(repoRoot(t), "scripts", "*.sh"))
	if err != nil || len(scripts) == 0 {
		t.Fatalf("list the scripts: %v, found %d", err, len(scripts))
	}
	for _, name := range scripts {
		if filepath.Base(name) == "lib.sh" {
			continue
		}
		body, err := os.ReadFile(name) //nolint:gosec // a path under the repository.
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var code strings.Builder
		for line := range strings.Lines(string(body)) {
			if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				code.WriteString(line)
			}
		}
		if !strings.HasPrefix(code.String(), prologue) {
			t.Errorf("scripts/%s does not start with:\n%s", filepath.Base(name), prologue)
		}
	}
}
