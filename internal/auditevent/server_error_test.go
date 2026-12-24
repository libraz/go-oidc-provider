package auditevent_test

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestServerErrorNames_AreUsedAndDocumented keeps the closed endpoint and
// stage names honest: each has a failure site, and the godoc of
// op/audit.EndpointServerError lists it.
func TestServerErrorNames_AreUsedAndDocumented(t *testing.T) {
	t.Parallel()

	root, sources := parseAuditSources(t)
	names, used := map[string]string{}, map[string]bool{}
	for _, source := range sources {
		if strings.HasSuffix(filepath.ToSlash(source.path), "internal/auditevent/server_error.go") {
			collectServerErrorNames(t, source.file, names)
			continue
		}
		ast.Inspect(source.file, func(node ast.Node) bool {
			if sel, ok := node.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "auditevent" {
					used[sel.Sel.Name] = true
				}
			}
			return true
		})
	}
	if len(names) < 79 {
		t.Fatalf("found %d endpoint and stage names, want at least 79", len(names))
	}
	raw, err := os.ReadFile(filepath.Join(root, "op", "audit", "audit.go")) //nolint:gosec // fixed path under the repository.
	if err != nil {
		t.Fatalf("read op/audit: %v", err)
	}
	_, doc, _ := strings.Cut(string(raw), "// EndpointServerError reports")
	doc, _, found := strings.Cut(doc, "EndpointServerError = ")
	if !found {
		t.Fatal("the godoc of op/audit.EndpointServerError was not found")
	}
	for identifier, value := range names {
		if !used[identifier] {
			t.Errorf("%s has no failure site", identifier)
		}
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(value) + `\b`).MatchString(doc) {
			t.Errorf("the godoc of op/audit.EndpointServerError does not list %q", value)
		}
	}
}

func collectServerErrorNames(t *testing.T, file *ast.File, names map[string]string) {
	t.Helper()
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			value := spec.(*ast.ValueSpec)
			literal, ok := value.Values[0].(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s is not a literal", value.Names[0].Name)
			}
			text, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatalf("unquote %s: %v", literal.Value, err)
			}
			names[value.Names[0].Name] = text
		}
	}
}
