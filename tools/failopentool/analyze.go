package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

// Finding is one branch that turns a storage failure into an answer.
type Finding struct {
	File string
	Line int
	// Func is the declaration the place is in, a method as "Type.Name".
	Func   string
	Callee string
	Detail string
}

// Key names the finding in the allowlist. It holds no line, so that an edit
// elsewhere in the file leaves the row alone.
func (f Finding) Key() string { return f.File + ":" + f.Func + ":" + f.Callee }

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.File, f.Line, f.Callee, f.Detail)
}

// Analyze reports the places in one file where the error of a storage read is
// lost and the code goes on as if the store had answered.
//
// A read's error is followed from the assignment that binds it to the end of
// its scope or its next assignment. It is lost when nothing on the way returns
// it, wraps it, tests it with errors.Is or passes it on, and one of these holds:
//
//	if err != nil || x == nil { return nil, false } // a branch answers for it
//	ok := err == nil && covered(x)                  // a boolean stands for it
//	x, _ := someStore.Get(...)                      // nobody looks at it
//
// The caller then cannot tell "there is no such record" from "the database did
// not answer", and every caller that has confused those two has failed open.
//
// known is what counts as a storage read: the methods [loadStoreMethods]
// derives from the op/store interfaces, and the helpers [reads.addHelpers]
// finds behind them. The gate parses without type information and so cannot
// resolve a call by its receiver's type. A same-named method on something that
// is not a store is a false positive the allowlist absorbs; the alternative, a
// check that needs a green build, is a check that is not there when it is most
// useful.
func Analyze(src source, known *reads) []Finding {
	a := &analysis{src: src, known: known}
	for _, d := range src.syntax.Decls {
		a.in = "package"
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			a.in = declaredName(fn)
			a.function(fn.Type, fn.Body)
		}
		ast.Inspect(d, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				a.function(lit.Type, lit.Body)
			}
			return true
		})
	}
	return a.out
}

// declaredName returns the name of a function, or "Type.Name" of a method.
func declaredName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if id, ok := uninstantiated(recv).(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// looksLikeError reports whether an identifier names an error value.
func looksLikeError(name string) bool {
	return name == "err" || strings.HasSuffix(name, "Err") || strings.HasPrefix(name, "err")
}

// answers reports whether a branch produces an answer rather than deferring:
// it returns, or it assigns a literal to something and falls through. What it
// returns does not matter, since the error is not in it.
//
// A branch that panics, continues a loop, or breaks is not answering
// the caller's question, so it is not what this gate speaks about.
func answers(body *ast.BlockStmt) bool {
	for _, s := range body.List {
		switch stmt := s.(type) {
		case *ast.ReturnStmt:
			return true
		case *ast.AssignStmt:
			if setsANegativeFlag(stmt) {
				return true
			}
		}
	}
	return false
}

// setsANegativeFlag reports whether an assignment sets a plain
// identifier — a "not found" flag, typically — to one of the values a
// fabricated negative answer is made of. A branch that sets such a flag
// and falls through answers the caller exactly as a `return false`
// would, one statement later.
//
// The token is required to be plain `=`: a `:=` declares a new local
// scoped to the if-block, which cannot be the flag the code after the
// block reads, so it is not this shape.
func setsANegativeFlag(assign *ast.AssignStmt) bool {
	if assign.Tok != token.ASSIGN || len(assign.Lhs) != len(assign.Rhs) {
		return false
	}
	for i, lhs := range assign.Lhs {
		if _, ok := lhs.(*ast.Ident); !ok {
			continue
		}
		if isNegativeLiteral(assign.Rhs[i]) {
			return true
		}
	}
	return false
}

// isNegativeLiteral reports whether an expression is one of the values a
// fabricated "no such record" answer is made of.
func isNegativeLiteral(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name == "nil" || v.Name == "false"
	case *ast.BasicLit:
		return v.Kind == token.INT && v.Value == "0"
	case *ast.CompositeLit:
		return len(v.Elts) == 0
	default:
		return false
	}
}
