package hygiene_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// localeOrder matches a sort or comm command that takes its order from the
// environment.
var localeOrder = regexp.MustCompile(`(?m)(?:^|[|(;&])[ \t]*(?:sort|comm)(?:[ \t)]|$)`)

// scriptsInLocaleOrder returns the shell scripts under dir that sort or compare
// lines without setting LC_ALL for the command.
func scriptsInLocaleOrder(tb testing.TB, dir string, least int) []string {
	tb.Helper()

	var found []string
	eachScript(tb, dir, least, func(rel, body string, _ os.FileMode, shell bool) {
		if shell && localeOrder.MatchString(commandLines(body)) {
			found = append(found, rel)
		}
	})
	return found
}

// TestScriptsSortInOneOrder pins that no script leaves the order of its lines
// to the locale of the machine: a generated file would differ between two.
func TestScriptsSortInOneOrder(t *testing.T) {
	t.Parallel()

	if found := scriptsInLocaleOrder(t, filepath.Join(repoRoot(t), "scripts"), leastScripts); len(found) > 0 {
		t.Errorf("sort or comm without LC_ALL=C: %v", found)
	}
}

// TestLocaleOrderCheckSeesEveryForm pins which scripts the check above reports.
func TestLocaleOrderCheckSeesEveryForm(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for name, body := range map[string]string{
		"set.sh":        "ls | LC_ALL=C sort -u\nLC_ALL=C comm -12 a b\n",
		"word.sh":       "# ls | sort\nlog sort order\n./sort.sh | sort-of\n",
		"pipe.sh":       "ls | sort -u\n",
		"end.sh":        "ls | sort\n",
		"substitute.sh": "x=\"$(comm -12 a b)\"\n",
		"continued.sh":  "ls \\\n  | sort -u\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/usr/bin/env bash\n"+body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	want := []string{"continued.sh", "end.sh", "pipe.sh", "substitute.sh"}
	if got := scriptsInLocaleOrder(t, dir, 6); !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}
