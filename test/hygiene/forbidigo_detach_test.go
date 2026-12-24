package hygiene_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestLintForbidsAnUnboundedDetach reads the linter configuration: the rule on
// context.WithoutCancel names the call, and outside tests only the home of
// timex.Detach is excused from it.
func TestLintForbidsAnUnboundedDetach(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".golangci.yml"))
	if err != nil {
		t.Fatalf("read the linter configuration: %v", err)
	}
	const call = "context.WithoutCancel"
	forbidden := false
	for _, m := range regexp.MustCompile(`(?m)^ +- pattern: (\S+)\n +pkg: (\S+)$`).FindAllStringSubmatch(string(raw), -1) {
		if regexp.MustCompile(m[1]).MatchString(call) && regexp.MustCompile(m[2]).MatchString("context") {
			forbidden = true
		}
	}
	if !forbidden {
		t.Errorf("no forbidigo rule matches %s", call)
	}

	_, exclusions, _ := strings.Cut(string(raw), "\n  exclusions:\n")
	excused := map[string]bool{}
	for _, rule := range strings.Split(exclusions, "\n      - path: ")[1:] {
		if !strings.Contains(rule, "- forbidigo\n") {
			continue
		}
		path, _, _ := strings.Cut(rule, "\n")
		if m := regexp.MustCompile(`(?m)^ +text: "?([^"\n]+)"?$`).FindStringSubmatch(rule); m != nil && !regexp.MustCompile(m[1]).MatchString(call) {
			continue
		}
		excused[path] = true
	}
	for _, path := range []string{`_test\.go`, "^internal/timex/"} {
		if !excused[path] {
			t.Errorf("%s is not among the excused paths %v; the scan lost it", path, excused)
		}
		delete(excused, path)
	}
	for path := range excused {
		t.Errorf("%s is excused from the rule on %s", path, call)
	}
}
