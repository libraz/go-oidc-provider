package hygiene_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// descriptionWriters are the functions that take an error_description, and
// descriptionFields the struct fields that hold one or a part of one.
var (
	descriptionWriters = []string{
		"WriteOAuthError", "WriteError", "emitAuthorizeError", "renderBrowserError", "renderServerError",
		"renderJARError", "rejectRequest", "reject", "newErr", "mgmtBadRequest", "authChallenge",
		"writeInvalidToken", "writeLogoutError", "bearerReject", "errInvalidClientMetadata",
		"errInvalidRedirectURI", "invalidRequest", "invalidToken", "invalidDPoPProof",
	}
	descriptionFields = []string{"Description", "ErrorDescription", "description", "desc", "refusal", "withLocalhost", "ipOnly"}
)

// TestErrorDescriptionLiterals_StayInTheAllowedSet asserts that the text the
// OP itself writes into an error_description uses only the characters RFC 6749
// §5.2 allows: printable ASCII without the double quote and the backslash.
func TestErrorDescriptionLiterals_StayInTheAllowedSet(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	fset := token.NewFileSet()
	seen := 0
	check := func(e ast.Node) {
		ast.Inspect(e, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Errorf("%s: unquote: %v", fset.Position(lit.Pos()), err)
				return true
			}
			seen++
			for _, r := range text {
				if r < 0x20 || r > 0x7E || r == '"' || r == '\\' {
					t.Errorf("%s: %q holds %q, which error_description may not", fset.Position(lit.Pos()), text, r)
					break
				}
			}
			return true
		})
	}
	inspect := func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			// A construction error reaches the embedder, never the wire.
			return !isConfigurationError(n)
		case *ast.CallExpr:
			if slices.Contains(descriptionWriters, calleeName(n)) {
				for _, a := range n.Args {
					check(a)
				}
			}
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok && slices.Contains(descriptionFields, id.Name) {
				check(n.Value)
			}
		case *ast.ValueSpec:
			if strings.Contains(strings.ToLower(n.Names[0].Name), "desc") {
				for _, v := range n.Values {
					check(v)
				}
			}
		}
		return true
	}
	for _, dir := range []string{"internal", "op"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, inspect)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	if seen < 600 {
		t.Errorf("checked %d literals, want at least 600; the scan stopped matching", seen)
	}
	t.Logf("checked %d literals", seen)
}

// isConfigurationError reports whether lit sets Code to the op package's
// construction-error code.
func isConfigurationError(lit *ast.CompositeLit) bool {
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, keyOK := kv.Key.(*ast.Ident)
		value, valueOK := kv.Value.(*ast.Ident)
		if keyOK && valueOK && key.Name == "Code" && value.Name == "codeConfiguration" {
			return true
		}
	}
	return false
}

// calleeName returns the last name of a call's function.
func calleeName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	default:
		return ""
	}
}
