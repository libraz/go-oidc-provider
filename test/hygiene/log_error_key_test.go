package hygiene_test

import (
	"go/ast"
	"go/token"
	"slices"
	"testing"
)

// logCalls are the functions of log/slog that take attribute keys.
var logCalls = []string{
	"Debug", "DebugContext", "Info", "InfoContext", "Warn", "WarnContext", "Error", "ErrorContext",
	"Log", "LogAttrs", "With", "Any", "String",
}

// TestLogLinesNameTheErrorKeyAlike: an operator filters on the key "error", so
// a line that names its error "err" is missed.
func TestLogLinesNameTheErrorKeyAlike(t *testing.T) {
	t.Parallel()

	keyed := 0
	for name, file := range parseLibrary(t) {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !slices.Contains(logCalls, fn.Sel.Name) {
				return true
			}
			for _, arg := range call.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				switch lit.Value {
				case `"error"`:
					keyed++
				case `"err"`:
					t.Errorf("%s: %s names the error \"err\", not \"error\"", name, fn.Sel.Name)
				}
			}
			return true
		})
	}
	if keyed < 10 {
		t.Errorf("found %d log calls with the key \"error\", the walk no longer reads them", keyed)
	}
}
