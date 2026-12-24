package tokenendpoint

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// tokenFormReaders are the packages that read a token request's form: this
// one, the client credential parser, and the custom grant dispatcher.
var tokenFormReaders = []string{".", "../clientauth", "../customgrant"}

// TestTokenSingleValuedParams_MatchesFormReads derives the set of form
// parameters the token endpoint reads as single-valued straight from the
// source and asserts the duplicate-parameter allow-list is exactly that
// set.
//
// The hand-maintained list is the only thing standing between a
// repeated request parameter and RFC 6749 §3.1's prohibition on it, and
// a parameter added to a grant handler without a matching row silently
// resolves to one occurrence instead of being rejected — the exact
// asymmetry an upstream proxy or WAF reading a different occurrence
// exploits. Enumerating the reads by hand in a table would reproduce
// the same failure mode one layer up, so the read set is recovered from
// the AST: any new Get call on a form fails this test until the
// allow-list grows a row.
func TestTokenSingleValuedParams_MatchesFormReads(t *testing.T) {
	t.Parallel()

	single, multi := formReads(t)
	for _, name := range tokenSingleValuedParams {
		if !slices.Contains(single, name) {
			t.Errorf("tokenSingleValuedParams names %q, which no Get call on a form reads: "+
				"the row is dead, or the scan lost the read", name)
		}
	}
	for _, name := range single {
		if !slices.Contains(tokenSingleValuedParams, name) {
			t.Errorf("form parameter %q is read via Get but is absent from tokenSingleValuedParams: "+
				"a repeated %q would be silently resolved to one occurrence", name, name)
		}
	}

	// The dual direction. A parameter the package reads as a slice is
	// multi-valued by construction, so listing it would reject a wire
	// shape its own RFC permits (RFC 8707 §2 "resource").
	for _, name := range multi {
		if slices.Contains(tokenSingleValuedParams, name) {
			t.Errorf("form parameter %q is read as a slice but appears in tokenSingleValuedParams: "+
				"the gate would reject a legitimately repeated %q", name, name)
		}
	}
}

// formReads scans the non-test sources of [tokenFormReaders] and returns the
// form parameter names read through Get (single-valued) and through indexing
// (multi-valued), each with duplicates collapsed.
func formReads(t *testing.T) (single, multi []string) {
	t.Helper()

	fset := token.NewFileSet()
	for _, dir := range tokenFormReaders {
		paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("list the sources of %s: %v, found %d", dir, err, len(paths))
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ones, lists := fileFormReads(file)
			for _, name := range ones {
				single = appendUnique(single, name)
			}
			for _, name := range lists {
				multi = appendUnique(multi, name)
			}
		}
	}
	return single, multi
}

// fileFormReads returns the form parameters file reads, in order.
func fileFormReads(file *ast.File) (single, multi []string) {
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if name, ok := formGetArg(node); ok {
				single = append(single, name)
			}
		case *ast.IndexExpr:
			if name, ok := formIndex(node); ok {
				multi = append(multi, name)
			}
		}
		return true
	})
	return single, multi
}

// TestFileFormReads_SeesEveryHolder feeds the scan each name a form is read
// under.
func TestFileFormReads_SeesEveryHolder(t *testing.T) {
	t.Parallel()

	file, err := parser.ParseFile(token.NewFileSet(), "synth.go", `package x
func f() {
	r.PostForm.Get("a")
	in.Form.Get("b")
	form.Get("c")
	r.Header.Get("D")
	_ = r.PostForm["e"]
	_ = form["f"]
	_ = other["g"]
}`, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	single, multi := fileFormReads(file)
	if want := []string{"a", "b", "c"}; !slices.Equal(single, want) {
		t.Errorf("single-valued reads = %v, want %v", single, want)
	}
	if want := []string{"e", "f"}; !slices.Equal(multi, want) {
		t.Errorf("multi-valued reads = %v, want %v", multi, want)
	}
}

// formGetArg reports the string literal passed to a `<form>.Get("name")`
// call.
func formGetArg(call *ast.CallExpr) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Get" || len(call.Args) != 1 {
		return "", false
	}
	if !isForm(sel.X) {
		return "", false
	}
	return stringLit(call.Args[0])
}

// formIndex reports the string literal used in a `<form>["name"]` index
// expression.
func formIndex(idx *ast.IndexExpr) (string, bool) {
	if !isForm(idx.X) {
		return "", false
	}
	return stringLit(idx.Index)
}

// isForm reports whether expr is a request form: a PostForm or Form field, or
// a variable named form.
func isForm(expr ast.Expr) bool {
	switch expr := expr.(type) {
	case *ast.SelectorExpr:
		return expr.Sel.Name == "PostForm" || expr.Sel.Name == "Form"
	case *ast.Ident:
		return expr.Name == "form"
	default:
		return false
	}
}

// stringLit unquotes expr when it is an untagged string literal.
func stringLit(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}

func appendUnique(dst []string, name string) []string {
	if slices.Contains(dst, name) {
		return dst
	}
	return append(dst, name)
}
