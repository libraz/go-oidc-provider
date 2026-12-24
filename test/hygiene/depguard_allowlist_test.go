package hygiene_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// depguardRule is one import rule of .golangci.yml: the packages it denies and
// the globs of the files it does not apply to.
type depguardRule struct {
	name   string
	denied []string
	exempt []string
}

var (
	depguardName   = regexp.MustCompile(`^ {8}([\w-]+):$`)
	depguardExempt = regexp.MustCompile(`^ {12}- "!(.+)"$`)
	depguardDenied = regexp.MustCompile(`^ {12}- pkg: (\S+)$`)
)

// depguardRules reads the import rules out of a linter configuration.
func depguardRules(config string) []depguardRule {
	var rules []depguardRule
	_, body, _ := strings.Cut(config, "\n    depguard:\n")
	for line := range strings.Lines(body) {
		line = strings.TrimRight(line, "\n")
		if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") {
			break
		}
		if m := depguardName.FindStringSubmatch(line); m != nil {
			rules = append(rules, depguardRule{name: m[1]})
			continue
		}
		if len(rules) == 0 {
			continue
		}
		rule := &rules[len(rules)-1]
		if m := depguardExempt.FindStringSubmatch(line); m != nil {
			rule.exempt = append(rule.exempt, m[1])
		}
		if m := depguardDenied.FindStringSubmatch(line); m != nil {
			rule.denied = append(rule.denied, m[1])
		}
	}
	return rules
}

// unusedExemptions returns "rule: glob" for every exempted path under which no
// file imports a package the rule denies. imports maps a file to its imports.
func unusedExemptions(rules []depguardRule, imports map[string][]string) []string {
	var unused []string
	for _, rule := range rules {
		for _, glob := range rule.exempt {
			if glob == "**/*_test.go" {
				continue
			}
			target := strings.TrimSuffix(strings.TrimPrefix(glob, "**"), "**")
			used := false
			for file, paths := range imports {
				if strings.Contains("/"+file, target) && slices.ContainsFunc(paths, rule.denies) {
					used = true
					break
				}
			}
			if !used {
				unused = append(unused, rule.name+": "+glob)
			}
		}
	}
	return unused
}

// denies reports whether the rule denies the import path.
func (r depguardRule) denies(path string) bool {
	return slices.ContainsFunc(r.denied, func(pkg string) bool { return strings.HasPrefix(path, pkg) })
}

// TestDepguardExemptionsAreUsed fails on a package an import rule exempts that
// no longer imports what the rule denies. Such an entry lets the import come
// back without the review the allow-list exists to cause.
func TestDepguardExemptionsAreUsed(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	config, err := os.ReadFile(filepath.Join(root, ".golangci.yml")) //nolint:gosec // fixed path under the repository.
	if err != nil {
		t.Fatalf("read the linter configuration: %v", err)
	}
	rules := depguardRules(string(config))
	var exempting int
	for _, rule := range rules {
		if len(rule.denied) == 0 {
			t.Errorf("rule %s denies nothing: the configuration was not read as it is written", rule.name)
		}
		if len(rule.exempt) > 0 {
			exempting++
		}
	}
	if exempting < 4 {
		t.Fatalf("read %d rules with exemptions, want at least 4: the configuration was not read as it is written", exempting)
	}
	for _, entry := range unusedExemptions(rules, libraryImportPaths(t, root)) {
		t.Errorf(".golangci.yml exempts a path that does not import what the rule denies; delete the entry: %s", entry)
	}
}

// libraryImportPaths returns the imports of every Go file under root that is
// not a test.
func libraryImportPaths(tb testing.TB, root string) map[string][]string {
	tb.Helper()

	imports := map[string][]string{}
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skippedDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			imports[filepath.ToSlash(rel)] = append(imports[filepath.ToSlash(rel)], path)
		}
		return nil
	})
	if err != nil {
		tb.Fatalf("walk %s: %v", root, err)
	}
	return imports
}

// TestDepguardExemptionScanReportsAnUnusedEntry pins that the scan tells an
// entry in use from one whose package dropped the import.
func TestDepguardExemptionScanReportsAnUnusedEntry(t *testing.T) {
	t.Parallel()

	rules := depguardRules(`linters:
  settings:
    depguard:
      rules:
        isolation:
          list-mode: lax
          files:
            - "!**/internal/used/**"
            - "!**/internal/dropped/**"
            - "!**/op/one.go"
            - "!**/op/other.go"
            - "!**/*_test.go"
          deny:
            - pkg: example.test/denied
              desc: "denied"
    gosec:
      excludes:
        - G104
`)
	got := unusedExemptions(rules, map[string][]string{
		"internal/used/a.go":    {"fmt", "example.test/denied/sub"},
		"internal/dropped/a.go": {"fmt"},
		"op/one.go":             {"example.test/denied"},
		"op/other.go":           {"example.test/allowed"},
	})
	want := []string{"isolation: **/internal/dropped/**", "isolation: **/op/other.go"}
	if !slices.Equal(got, want) {
		t.Errorf("unused entries = %v, want %v", got, want)
	}
}
