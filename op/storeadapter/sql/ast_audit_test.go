//nolint:testpackage // test references unexported forbiddenSelector helper.
package oidcsql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestQueriesIsSoleSQLBuilder is Layer 5 of the SQL-injection
// defence: it walks every .go source file in the package and asserts
// that no file other than queries.go joins or formats a [nameMap] field,
// or a field that holds one table's name, into a string.
//
// The check is structural — it parses the AST rather than grepping —
// so renaming a substore or reordering operands cannot bypass it. A
// future change that interpolates a table name outside queries.go
// fails this test before it can ship.
//
// Allowed locations:
//   - queries.go  : assembles SQL templates (the entire point)
//   - identifier.go : reads fields to drive schema-string rewriting via
//     [strings.ReplaceAll]; not a SQL build site, but the AST shape
//     happens to mirror buildQueries so the file is allow-listed.
//   - migrate.go, for the version table only: [Store.Migrate] is its one
//     user and creates it, so no substore holds its statements. Its name
//     passed the same validation as every other when the store was built.
func TestQueriesIsSoleSQLBuilder(t *testing.T) {
	t.Parallel()

	allowed := map[string]bool{
		"queries.go":    true,
		"identifier.go": true,
	}

	nameFields := tableNameFields(t)
	nameMapFields := nameMapFieldSet(t)

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		if allowed[name] {
			continue
		}
		path := filepath.Join(".", name)
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		fields := nameFields
		if name == "migrate.go" {
			fields = nameMapFields
		}
		for _, pos := range concatenatedNames(file, fields) {
			at := fset.Position(pos)
			t.Errorf("%s:%d: a table name built into a string — move to queries.go", at.Filename, at.Line)
		}
	}
}

// tableNameField is the field in which a struct of this package holds the
// name of one table.
const tableNameField = "table"

// tableNameFields returns the fields a table name is read from.
func tableNameFields(t *testing.T) map[string]bool {
	t.Helper()
	fields := nameMapFieldSet(t)
	fields[tableNameField] = true
	return fields
}

// concatenatedNames returns where file concatenates or formats one of fields.
// The name in an error's text is no statement, so fmt.Errorf may take one.
func concatenatedNames(file *ast.File, fields map[string]bool) []token.Pos {
	var found []token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if ok && bin.Op == token.ADD && (forbiddenSelector(bin.X, fields) || forbiddenSelector(bin.Y, fields)) {
			found = append(found, bin.Pos())
		}
		if callsMethod(n, "Sprintf") || callsMethod(n, "Fprintf") || callsMethod(n, "Appendf") {
			if slices.ContainsFunc(n.(*ast.CallExpr).Args, func(arg ast.Expr) bool { return forbiddenSelector(arg, fields) }) {
				found = append(found, n.Pos())
			}
		}
		return true
	})
	return found
}

// TestTransactionGateHasNoBypass asserts that tx.go is the only file
// that opens a transaction.
//
// [Dialect.serializesTransactions] promises at most one open
// transaction on an engine that cannot resolve two, and the gate that
// keeps that promise is taken in exactly two places: the public
// [Store.BeginTx] and [Store.beginInternalTx]. A substore that reaches
// for the *sql.DB directly gets a transaction the gate never counted,
// and nothing about the resulting code looks wrong — the failure shows
// up as an intermittent driver error under concurrency, on one engine,
// in a deployment shape CI does not run. The structural check is what
// makes that unwritable rather than merely discouraged.
//
// A transaction opened by its SQL text escapes the gate in the same way, so
// a BEGIN statement is refused outside [beginStatementSites].
func TestTransactionGateHasNoBypass(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	begun := map[string]bool{}
	for _, name := range packageSources(t) {
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for fn, pos := range beginStatements(file) {
			site := name + " " + fn
			begun[site] = true
			if beginStatementSites[site] == "" {
				at := fset.Position(pos)
				t.Errorf("%s:%d: %s opens a transaction by its SQL text, which the transaction gate never counts",
					at.Filename, at.Line, fn)
			}
		}
		if name != "tx.go" {
			ast.Inspect(file, func(n ast.Node) bool {
				if callsMethod(n, "BeginTx") || callsMethod(n, "beginInternalTx") {
					pos := fset.Position(n.Pos())
					t.Errorf("%s:%d: opens a transaction outside tx.go — route it through Store.inInternalTx, "+
						"which takes the transaction gate and re-runs a transaction the engine aborted for a lock conflict",
						pos.Filename, pos.Line)
				}
				return true
			})
			continue
		}
		// Within tx.go, every function that opens a transaction has to
		// take the gate first.
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var opens, gates bool
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				opens = opens || callsMethod(n, "BeginTx")
				gates = gates || callsMethod(n, "acquireTxGate")
				return true
			})
			if opens && !gates {
				pos := fset.Position(fn.Pos())
				t.Errorf("%s:%d: %s opens a transaction without acquiring the transaction gate",
					pos.Filename, pos.Line, fn.Name.Name)
			}
		}
	}
	for site := range beginStatementSites {
		if !begun[site] {
			t.Errorf("%s is listed but opens no transaction by its SQL text", site)
		}
	}
}

// beginStatementSites lists the functions that open a transaction by its SQL
// text, with the reason the gate still counts it.
var beginStatementSites = map[string]string{
	"migrate.go applySQLite": "takes the write lock before it reads the version, which BeginTx cannot do, " +
		"on the migration's own connection, for which the gate was taken",
}

// beginStatements returns the functions of file that hold a statement opening
// a transaction, with its position.
func beginStatements(file *ast.File) map[string]token.Pos {
	found := map[string]token.Pos{}
	for _, decl := range file.Decls {
		name := "a declaration"
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name = fn.Name.Name
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			words := strings.Fields(strings.ToUpper(strings.Trim(lit.Value, "`\"")))
			if len(words) > 0 && (strings.TrimRight(words[0], ";") == "BEGIN" || len(words) > 1 && words[0] == "START" && strings.HasPrefix(words[1], "TRANSACTION")) {
				found[name] = lit.Pos()
			}
			return true
		})
	}
	return found
}

// TestBeginStatements_SeesTheSQLText feeds the scan the statements that open a
// transaction and texts that only mention one.
func TestBeginStatements_SeesTheSQLText(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		`"BEGIN"`:                          true,
		`"BEGIN IMMEDIATE"`:                true,
		"`\n\tbegin;`":                     true,
		`"START TRANSACTION"`:              true,
		`"oidcsql: begin transaction: %w"`: false,
		`"SELECT version FROM t"`:          false,
		`"beginning"`:                      false,
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "synth.go", "package x\nfunc f() { exec("+text+") }", parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", text, err)
		}
		if _, got := beginStatements(file)["f"]; got != want {
			t.Errorf("%s: reported = %v, want %v", text, got, want)
		}
	}
}

// callsMethod reports whether n is a call to a method with the given
// name, whatever the receiver expression is.
func callsMethod(n ast.Node, name string) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == name
}

// packageSources lists the package's non-test .go files.
func packageSources(t *testing.T) []string {
	t.Helper()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		out = append(out, name)
	}
	if len(out) < 42 {
		t.Fatalf("found %d package sources, want at least 42; this test stopped checking some", len(out))
	}
	return out
}

func nameMapFieldSet(t *testing.T) map[string]bool {
	t.Helper()
	typ := reflect.TypeOf(nameMap{})
	fields := make(map[string]bool, typ.NumField())
	for i := range typ.NumField() {
		fields[typ.Field(i).Name] = true
	}
	// all() lists the DDL's tables; the version table is the one extra field.
	if len(fields) != len(defaultNames().all())+1 {
		t.Fatalf("nameMap field count=%d, defaultNames().all()+version table=%d", len(fields), len(defaultNames().all())+1)
	}
	return fields
}

// TestForbiddenSelector_DetectsConcatenation feeds the [forbiddenSelector]
// helper a synthetic AST containing the exact pattern Layer 5 is meant
// to catch. If the detector itself regresses, this test surfaces the
// regression independent of the package's actual sources.
func TestForbiddenSelector_DetectsConcatenation(t *testing.T) {
	t.Parallel()
	fields := tableNameFields(t)
	cases := []struct {
		name      string
		src       string
		mustCatch bool
	}{
		{
			name: "parent-names-field concat",
			src: `package x
func f(s S) string {
    return "INSERT INTO " + s.parent.names.refreshes + " VALUES"
}`,
			mustCatch: true,
		},
		{
			name: "direct names-field concat",
			src: `package x
func f(n NameMap) string {
    return "DELETE FROM " + n.clients + " WHERE id = ?"
}`,
			mustCatch: true,
		},
		{
			name: "name of one table held in a field",
			src: `package x
func f(m M) string {
    return "DELETE FROM " + m.table
}`,
			mustCatch: true,
		},
		{
			name: "name formatted into a statement",
			src: `package x
func f(m M) string {
    return fmt.Sprintf("DELETE FROM %s", m.table)
}`,
			mustCatch: true,
		},
		{
			name: "name in an error's text",
			src: `package x
func f(m M) error {
    return fmt.Errorf("read %s", m.table)
}`,
			mustCatch: false,
		},
		{
			// The aggressive detector flags this too — that is by
			// design (see [forbiddenSelector] doc comment): any
			// future struct that shares a field name with nameMap
			// and gets concatenated should hit a review gate before
			// shipping. Within the package's actual sources no such
			// collision exists.
			name: "unrelated struct field with same name (over-strict by design)",
			src: `package x
type unrelated struct{ refreshes string }
func f(u unrelated) string {
    return "x" + u.refreshes
}`,
			mustCatch: true,
		},
		{
			name: "no-concat reference is fine",
			src: `package x
func f(s S) string {
    return s.parent.names.refreshes
}`,
			mustCatch: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "synth.go", c.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			caught := len(concatenatedNames(file, fields)) > 0
			if caught != c.mustCatch {
				t.Errorf("caught=%v, want %v\nsrc:%s", caught, c.mustCatch, c.src)
			}
		})
	}
}

// forbiddenSelector reports whether expr is a SelectorExpr whose
// trailing field name is one of nameMapFields. The check is
// deliberately aggressive: any `<expr>.<nameMapField>` access inside a
// string-concatenation BinaryExpr is flagged regardless of the
// receiver type. The reasoning is twofold:
//
//  1. Within this package, no unrelated struct shares a field name
//     with nameMap _and_ uses that field in string concatenation, so
//     the aggressive policy has zero false positives in practice.
//  2. A hypothetical future struct that *did* share a name and want
//     to be concatenated would be exactly the kind of change that
//     should hit a review gate before shipping.
//
// If a legitimate need ever arises, allow-list the offending file via
// TestQueriesIsSoleSQLBuilder rather than weakening this detector.
func forbiddenSelector(expr ast.Expr, nameMapFields map[string]bool) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return nameMapFields[sel.Sel.Name]
}
