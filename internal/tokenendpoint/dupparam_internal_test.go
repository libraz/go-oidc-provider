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
	held := map[string]bool{"form": true}
	ast.Inspect(file, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
			for i, value := range assign.Rhs {
				if name, ok := assign.Lhs[i].(*ast.Ident); ok && isForm(value, held) {
					held[name.Name] = true
				}
			}
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			// A count of the values asks whether one is present and reads none.
			if fn, ok := node.Fun.(*ast.Ident); ok && fn.Name == "len" && len(node.Args) == 1 {
				_, counted := node.Args[0].(*ast.IndexExpr)
				return !counted
			}
			if name, ok := formGetArg(node, held); ok {
				single = append(single, name)
			}
		case *ast.IndexExpr:
			if name, ok := formIndex(node, held); ok {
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
	v := r.PostForm
	v.Get("h")
	r.PostFormValue("i")
	r.FormValue("j")
	r.Header.Get("D")
	_ = r.PostForm["e"]
	_ = form["f"]
	_ = other["g"]
	_ = len(form["k"]) > 0
	_ = len(form.Get("l")) > 0
}`, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	single, multi := fileFormReads(file)
	if want := []string{"a", "b", "c", "h", "i", "j", "l"}; !slices.Equal(single, want) {
		t.Errorf("single-valued reads = %v, want %v", single, want)
	}
	if want := []string{"e", "f"}; !slices.Equal(multi, want) {
		t.Errorf("multi-valued reads = %v, want %v", multi, want)
	}
}

// formGetArg reports the string literal passed to a `<form>.Get("name")`
// call, or to one of the request's own shorthands for it.
func formGetArg(call *ast.CallExpr, held map[string]bool) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 1 {
		return "", false
	}
	switch sel.Sel.Name {
	case "PostFormValue", "FormValue":
	case "Get":
		if !isForm(sel.X, held) {
			return "", false
		}
	default:
		return "", false
	}
	return stringLit(call.Args[0])
}

// formIndex reports the string literal used in a `<form>["name"]` index
// expression.
func formIndex(idx *ast.IndexExpr, held map[string]bool) (string, bool) {
	if !isForm(idx.X, held) {
		return "", false
	}
	return stringLit(idx.Index)
}

// isForm reports whether expr is a request form: a PostForm or Form field, or
// a variable in held.
func isForm(expr ast.Expr, held map[string]bool) bool {
	switch expr := expr.(type) {
	case *ast.SelectorExpr:
		return expr.Sel.Name == "PostForm" || expr.Sel.Name == "Form"
	case *ast.Ident:
		return held[expr.Name]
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
