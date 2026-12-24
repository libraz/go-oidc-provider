package hygiene_test

import (
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// terminalGate is the function that settles whether an /authorize request may
// end in an authorization code.
const terminalGate = "validateTerminalAuthorization"

// codeSaves lists the functions that store an authorization code, with the
// step that fixes what the code will grant. Every function that takes the step
// runs [terminalGate] first.
var codeSaves = map[string]string{
	// The code is written from the completion record, on this request or a
	// later one, and only this step builds such a record.
	"internal/authorizeendpoint attemptDurableCompletion":   "prepareCompletionIntent",
	"internal/authorizeendpoint attemptSilentAuthorization": "Save",
}

// codeSaveScan is what the scan learns about how a code comes to be stored.
type codeSaveScan struct {
	saves   []string // the functions that call Save of an authorization code store
	intents []string // the functions that build a completion record
	steps   []string // the functions that take a step of codeSaves
	ungated []string // those of steps that take it before the gate
}

// TestAuthorizationCodes_AreSavedBehindTheTerminalGate fails on a function that
// stores an authorization code and is not in [codeSaves], and on one that takes
// the step named there without the gate.
func TestAuthorizationCodes_AreSavedBehindTheTerminalGate(t *testing.T) {
	t.Parallel()

	scan := scanCodeSaves(t, nil)
	for _, site := range scan.saves {
		if codeSaves[site] == "" {
			t.Errorf("%s stores an authorization code; call %s before it and list it in codeSaves", site, terminalGate)
		}
	}
	for site := range codeSaves {
		if !slices.Contains(scan.saves, site) {
			t.Errorf("%s is listed but stores no authorization code", site)
		}
	}
	for _, site := range scan.ungated {
		t.Errorf("%s decides what an authorization code grants without running %s first", site, terminalGate)
	}
	if want := []string{"internal/authorizeendpoint prepareCompletionIntent"}; !slices.Equal(scan.intents, want) {
		t.Errorf("a completion record is built by %v, want only %v", scan.intents, want)
	}
	if len(scan.steps) < len(codeSaves) {
		t.Errorf("found %v taking the steps of %d saves; the scan lost one", scan.steps, len(codeSaves))
	}
}

// TestCodeSaveScan_SeesANewSite adds the shapes a new exit could take to the
// endpoint's sources and expects the scan to name each.
func TestCodeSaveScan_SeesANewSite(t *testing.T) {
	t.Parallel()

	path := filepath.Join(repoRoot(t), "internal", "authorizeendpoint", "completion.go")
	raw, err := os.ReadFile(path) //nolint:gosec // fixed path under the repository.
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	scan := scanCodeSaves(t, map[string]string{path: string(raw) + `
func savesDirectly(ctx context.Context, deps resolved, code *store.AuthorizationCode) error {
	codes := deps.Codes
	return codes.Save(ctx, code)
}

func savesByValue(deps resolved) func(context.Context, *store.AuthorizationCode) error {
	return deps.Codes.Save
}

func gatesInABranch(r *http.Request, deps resolved, rec *store.Interaction, st authn.State, res interaction.Result, c grantAuthContext, d scopeDecision, req *authorize.Request) (*authorize.CompletionIntent, error) {
	if d.answered {
		if _, err := validateTerminalAuthorization(r.Context(), deps, req, terminalAuthorization{}); err != nil {
			return nil, err
		}
	}
	return prepareCompletionIntent(r, deps, rec, st, res, c, c, d, req)
}

func ignoresTheRefusal(r *http.Request, deps resolved, rec *store.Interaction, st authn.State, res interaction.Result, c grantAuthContext, d scopeDecision, req *authorize.Request) (*authorize.CompletionIntent, error) {
	if _, err := validateTerminalAuthorization(r.Context(), deps, req, terminalAuthorization{}); err != nil && d.answered {
		return nil, err
	}
	return prepareCompletionIntent(r, deps, rec, st, res, c, c, d, req)
}

func goesOnAfterTheRefusal(r *http.Request, deps resolved, rec *store.Interaction, st authn.State, res interaction.Result, c grantAuthContext, d scopeDecision, req *authorize.Request) (*authorize.CompletionIntent, error) {
	_, err := validateTerminalAuthorization(r.Context(), deps, req, terminalAuthorization{})
	if err != nil {
		d.answered = false
	}
	return prepareCompletionIntent(r, deps, rec, st, res, c, c, d, req)
}

var savesFromAVariable = func(ctx context.Context, deps resolved, code *store.AuthorizationCode) error {
	return deps.Codes.Save(ctx, code)
}

func buildsARecord() authorize.CompletionIntent { return authorize.CompletionIntent{} }
`})
	const pkg = "internal/authorizeendpoint "
	for _, tc := range []struct {
		what string
		in   []string
		site string
	}{
		{"a save through a variable", scan.saves, "savesDirectly"},
		{"a save handed on as a function", scan.saves, "savesByValue"},
		{"a gate that only one branch runs", scan.ungated, "gatesInABranch"},
		{"a refusal that a second condition can ignore", scan.ungated, "ignoresTheRefusal"},
		{"a refusal that ends nothing", scan.ungated, "goesOnAfterTheRefusal"},
		{"a save in a function held by a variable", scan.saves, "a package variable"},
		{"a completion record built elsewhere", scan.intents, "buildsARecord"},
	} {
		if !slices.Contains(tc.in, pkg+tc.site) {
			t.Errorf("the scan does not report %s: %v", tc.what, tc.in)
		}
	}
}

// scanCodeSaves reads the library's packages. The stores and the test support
// packages implement or fill the store and answer no request.
func scanCodeSaves(tb testing.TB, replaced map[string]string) codeSaveScan {
	tb.Helper()

	var scan codeSaveScan
	eachCheckedPackage(tb, token.NewFileSet(), replaced, func(pkg string, files []*ast.File, info *types.Info) {
		if strings.HasPrefix(pkg, "op/storeadapter/") || strings.HasPrefix(pkg, "internal/testutil/") || pkg == "op/store/contract" {
			return
		}
		for _, file := range files {
			for _, decl := range file.Decls {
				switch decl := decl.(type) {
				case *ast.FuncDecl:
					if decl.Body != nil {
						scan.visit(pkg+" "+decl.Name.Name, pkg, decl.Body, info)
					}
				case *ast.GenDecl:
					// A function held by a package variable has no name to list.
					ast.Inspect(decl, func(n ast.Node) bool {
						if lit, ok := n.(*ast.FuncLit); ok {
							scan.visit(pkg+" a package variable", pkg, lit.Body, info)
							return false
						}
						return true
					})
				}
			}
		}
	})
	slices.Sort(scan.saves)
	slices.Sort(scan.intents)
	return scan
}

// visit records what the function of pkg reported as site does.
func (s *codeSaveScan) visit(site, pkg string, body *ast.BlockStmt, info *types.Info) {
	saves := holds(body, func(n ast.Node) bool { return isCodeSave(n, info) })
	if saves {
		s.saves = append(s.saves, site)
	}
	if holds(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		return ok && namedType(info.TypeOf(lit)) == modulePath+"internal/authorize.CompletionIntent"
	}) {
		s.intents = append(s.intents, site)
	}

	takesStep := func(n ast.Node) bool {
		if saves && codeSaves[site] == "Save" {
			return isCodeSave(n, info)
		}
		return usesStep(n, pkg, info)
	}
	if !holds(body, takesStep) {
		return
	}
	s.steps = append(s.steps, site)
	for i, stmt := range body.List {
		if holds(stmt, takesStep) {
			s.ungated = append(s.ungated, site)
			return
		}
		if passesGate(body.List[i:]) {
			return
		}
	}
}

// usesStep reports whether n names a function of pkg that [codeSaves] gives as
// a step.
func usesStep(n ast.Node, pkg string, info *types.Info) bool {
	ident, ok := n.(*ast.Ident)
	if !ok {
		return false
	}
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != modulePath+pkg {
		return false
	}
	for site, step := range codeSaves {
		if strings.HasPrefix(site, pkg+" ") && step == fn.Name() {
			return true
		}
	}
	return false
}

// passesGate reports whether stmts start with a call of the gate that ends the
// function when the gate refuses: an if with the call in its first part, or an
// assignment followed by an if. A call inside a block may be skipped.
func passesGate(stmts []ast.Stmt) bool {
	branch, ok := stmts[0].(*ast.IfStmt)
	call := stmts[0]
	switch {
	case ok:
		call = branch.Init
	case len(stmts) > 1:
		branch, _ = stmts[1].(*ast.IfStmt)
	}
	assign, ok := call.(*ast.AssignStmt)
	if !ok || branch == nil || len(assign.Rhs) != 1 {
		return false
	}
	gate, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok || calleeName(gate.Fun) != terminalGate {
		return false
	}
	refused, ok := assign.Lhs[len(assign.Lhs)-1].(*ast.Ident)
	if !ok || !isNotNil(branch.Cond, refused.Name) || len(branch.Body.List) == 0 {
		return false
	}
	_, ends := branch.Body.List[len(branch.Body.List)-1].(*ast.ReturnStmt)
	return ends
}

// isNotNil reports whether cond is exactly "name != nil".
func isNotNil(cond ast.Expr, name string) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	left, ok := bin.X.(*ast.Ident)
	right, isIdent := bin.Y.(*ast.Ident)
	return ok && isIdent && left.Name == name && right.Name == "nil"
}

// isCodeSave reports whether n selects Save of an authorization code store.
func isCodeSave(n ast.Node, info *types.Info) bool {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Save" {
		return false
	}
	selection := info.Selections[sel]
	return selection != nil && namedType(selection.Recv()) == modulePath+"op/store.AuthorizationCodeStore"
}

// holds reports whether match accepts a node under root.
func holds(root ast.Node, match func(ast.Node) bool) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		found = found || n != nil && match(n)
		return !found
	})
	return found
}

// namedType returns "package.Name" of a named type, or "".
func namedType(typ types.Type) string {
	named, ok := typ.(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return ""
	}
	return named.Obj().Pkg().Path() + "." + named.Obj().Name()
}
