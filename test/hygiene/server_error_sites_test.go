package hygiene_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// serverErrorSites lists every function that answers 500 or 503 by itself,
// with the reason the failure still reaches the audit stream. A failure
// inside the OP goes through endpointsupport.FailServerError or FailPlain,
// which raise endpoint.server_error, so a new site belongs there and not here.
var serverErrorSites = map[string]string{
	"internal/authorizeendpoint/authorize.go writeAuthorizeValidationError": "calls reportServerError",
	"internal/authorizeendpoint/callback.go writeCallbackServerError":       "calls reportServerError",
	"internal/authorizeendpoint/error.go renderServerError":                 "calls reportServerError",
	"internal/authorizeendpoint/jar_consumption.go fetchJARRequestURI":      "calls reportServerError",
	"internal/authorizeendpoint/jarm_emit.go writeJARMFailure":              "failJARM reports and is its only caller",
	"internal/customgrant/tokenexchange/errors.go WriteOAuthError":          "the token endpoint reports what a grant handler answers",
	"internal/dpop/writeerror.go WriteError":                                "callers report through DPoPFault",
	"internal/endpointsupport/bearer.go WriteResponse":                      "RejectBearer reports a store fault instead of calling it",
	"internal/endpointsupport/bearer.go bearerStoreFault":                   "RejectBearer reports it",
	"internal/endpointsupport/errorresponse.go WriteAuthnError":             "returns the failed stage for the caller to report",
	"internal/endpointsupport/server_error.go FailPlain":                    "calls ReportServerError",
	"internal/endpointsupport/server_error.go FailServerError":              "calls ReportServerError",
	"internal/endsession/handler.go resolveByClientID":                      "calls reportLogoutFault",
	"internal/endsession/handler.go serve":                                  "calls reportLogoutFault",
	"internal/endsession/page.go failLogout":                                "calls reportLogoutFault",
	"internal/endsession/session.go admitSessionLookup":                     "calls reportLogoutFault",
	"internal/httpx/json.go writeServerError":                               "WriteJSON returns the encoding error to its caller",
	"internal/jar/error.go WireError":                                       "every endpoint reports a server_error code",
	"internal/tokenendpoint/jwtbearer.go writeAssertionRejection":           "calls reportTokenFault",
	"internal/tokenendpoint/pollgrant.go pollAuthError":                     "the polling grants report the status it returns",
	"internal/tokenendpoint/server_error.go failTokenDescribed":             "calls reportTokenFault",
	"op/error.go WriteOAuthError":                                           "the token endpoint reports what a grant handler answers",
	"op/error.go httpStatusFor":                                             "the status WriteOAuthError writes",
}

// TestServerErrorSitesReachTheAuditStream finds the functions that write a
// 500 or 503 and compares them with the list. An entry without a site is
// stale.
func TestServerErrorSitesReachTheAuditStream(t *testing.T) {
	t.Parallel()

	found := opFuncSites(t, serverErrorAnswer)
	for site, pos := range found {
		if _, ok := serverErrorSites[site]; !ok {
			t.Errorf("%s:%d: %s answers 500 or 503 by itself; use endpointsupport.FailServerError, "+
				"or list the function here with the way its failure is reported",
				pos.Filename, pos.Line, site)
		}
	}
	for site := range serverErrorSites {
		if _, ok := found[site]; !ok {
			t.Errorf("%s is listed but answers no 500 or 503", site)
		}
	}
}

// auditErrorTextSites lists the functions that raise an audit event and
// also turn an error into text, with the reason none of it is an internal
// error's. An audit event names a failure by auditevent.FailureExtras: the
// text of a store's or signer's error may hold identifiers or credentials.
var auditErrorTextSites = map[string]string{
	"internal/authorizeendpoint/interaction.go serveInteractionDelete":       "a fixed text, for the answer",
	"internal/registrationendpoint/manage.go handleUpdate":                   "the answer to the client, not the event",
	"internal/registrationendpoint/register.go writeMetadataValidationError": "the answer to the client, not the event",
}

// TestAuditEventsCarryNoErrorText finds the functions that put an error, or
// its text, into a map of event members, and those that raise an event and
// read an error's text, and compares them with the list.
func TestAuditEventsCarryNoErrorText(t *testing.T) {
	t.Parallel()

	found := opFuncSites(t, auditErrorText)
	for site, pos := range found {
		if _, ok := auditErrorTextSites[site]; !ok {
			t.Errorf("%s:%d: %s may put an error's text into an audit event; use auditevent.FailureExtras, "+
				"or list the function here with where the text goes",
				pos.Filename, pos.Line, site)
		}
	}
	for site := range auditErrorTextSites {
		if _, ok := found[site]; !ok {
			t.Errorf("%s is listed but reads no error text", site)
		}
	}
}

// auditCauselessSites lists the functions that raise a failure event without
// a cause, with the reason there is no error to log.
var auditCauselessSites = map[string]string{
	"internal/backchannel/coordinator.go emitFanOutShed": "a limit was reached, nothing failed",
	"internal/ssf/worker.go abandon":                     "the cause is in the delivery outcome it passes on",
}

// TestFailureEventsCarryTheirCause finds the failure events raised without
// Event.Cause, the only way the error behind one reaches the operational
// log. A failure event is one at error level, or one with a failure stage.
// An event whose level the function is given may be one, so it takes a cause
// too, and a call that raises it at error level names the cause.
func TestFailureEventsCarryTheirCause(t *testing.T) {
	t.Parallel()

	found := opFuncSites(t, causelessEvent)
	for site, pos := range found {
		if _, ok := auditCauselessSites[site]; !ok {
			t.Errorf("%s:%d: %s raises a failure event without Cause, so its error is recorded nowhere",
				pos.Filename, pos.Line, site)
		}
	}
	for site := range auditCauselessSites {
		if _, ok := found[site]; !ok {
			t.Errorf("%s is listed but raises no failure event without a cause", site)
		}
	}
}

// causelessEvent returns the position of the first audit.Event literal in fn
// that may report a failure and sets no Cause, or of the first call that
// raises an event at error level and passes nil for its cause.
func causelessEvent(fn *ast.FuncDecl) token.Pos {
	staged := map[string]bool{}
	pos := token.NoPos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if pos.IsValid() {
			return false
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			if name := stagedVariable(n, staged); name != "" {
				staged[name] = true
			}
		case *ast.CompositeLit:
			fields := eventFields(n)
			failed := isFailureExtras(fields["Extras"], staged) || isErrorLevel(fields["Level"]) || isParameter(fn, fields["Level"])
			if fields["Cause"] == nil && failed {
				pos = n.Pos()
			}
		case *ast.CallExpr:
			if calleeName(n.Fun) != "emit" || !slices.ContainsFunc(n.Args, isErrorLevel) {
				return true
			}
			if last, ok := n.Args[len(n.Args)-1].(*ast.Ident); ok && last.Name == "nil" {
				pos = n.Pos()
			}
		}
		return true
	})
	return pos
}

// stagedVariable returns the variable of event members that assign gives a
// failure stage, whole or as one member, or "".
func stagedVariable(assign *ast.AssignStmt, staged map[string]bool) string {
	switch lhs := assign.Lhs[0].(type) {
	case *ast.Ident:
		if isFailureExtras(assign.Rhs[0], staged) {
			return lhs.Name
		}
	case *ast.IndexExpr:
		key, _ := lhs.Index.(*ast.BasicLit)
		if name, ok := lhs.X.(*ast.Ident); ok && key != nil && key.Value == `"failure_stage"` {
			return name.Name
		}
	}
	return ""
}

// isErrorLevel reports whether expr is the audit package's LevelError.
func isErrorLevel(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "LevelError"
}

// isParameter reports whether expr names a parameter of fn.
func isParameter(fn *ast.FuncDecl, expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && slices.ContainsFunc(fn.Type.Params.List, func(field *ast.Field) bool {
		return slices.ContainsFunc(field.Names, func(name *ast.Ident) bool { return name.Name == ident.Name })
	})
}

// TestCauselessEvent_SeesEveryShape feeds the scan each way a failure event is
// written.
func TestCauselessEvent_SeesEveryShape(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"error level":                  {`e.Emit(audit.Event{Level: audit.LevelError})`, true},
		"error level with a cause":     {`e.Emit(audit.Event{Level: audit.LevelError, Cause: err})`, false},
		"level given to the function":  {`e.Emit(audit.Event{Level: level})`, true},
		"given level, with a cause":    {`e.Emit(audit.Event{Level: level, Cause: err})`, false},
		"level chosen in the function": {`lower := audit.LevelWarn; e.Emit(audit.Event{Level: lower})`, false},
		"stage in the literal":         {`e.Emit(audit.Event{Extras: map[string]any{"failure_stage": "x"}})`, true},
		"stage set on a variable":      {`x := map[string]any{}; x["failure_stage"] = "x"; e.Emit(audit.Event{Extras: x})`, true},
		"stage set, with a cause":      {`x := map[string]any{}; x["failure_stage"] = "x"; e.Emit(audit.Event{Extras: x, Cause: err})`, false},
		"another member set":           {`x := map[string]any{}; x["reason"] = "x"; e.Emit(audit.Event{Extras: x})`, false},
		"error level, nil cause":       {`h.emit("x", audit.LevelError, nil)`, true},
		"error level, cause passed":    {`h.emit("x", audit.LevelError, err)`, false},
		"info level, nil cause":        {`h.emit("x", audit.LevelInfo, nil)`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			file, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc f(level audit.Level, err error) {"+tc.body+"}", parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := causelessEvent(file.Decls[0].(*ast.FuncDecl)).IsValid(); got != tc.want {
				t.Errorf("reported = %v, want %v", got, tc.want)
			}
		})
	}
}

// isFailureExtras reports whether expr is a set of event members that names
// a failure stage: built in place, or held by a variable in staged.
func isFailureExtras(expr ast.Expr, staged map[string]bool) bool {
	switch expr := expr.(type) {
	case *ast.Ident:
		return staged[expr.Name]
	case *ast.CallExpr:
		return calleeName(expr.Fun) == "FailureExtras"
	case *ast.CompositeLit:
		for _, elt := range expr.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.BasicLit); ok && key.Value == `"failure_stage"` {
					return true
				}
			}
		}
	}
	return false
}

// eventFields returns the fields lit sets when it is an audit.Event.
func eventFields(lit *ast.CompositeLit) map[string]ast.Expr {
	if sel, ok := lit.Type.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Event" {
		return nil
	}
	fields := map[string]ast.Expr{}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				fields[key.Name] = kv.Value
			}
		}
	}
	return fields
}

// auditErrorText returns the position in fn of an error put into a map, or
// of an error's text read by a function that raises an event.
func auditErrorText(fn *ast.FuncDecl) token.Pos {
	member, text, raises := token.NoPos, token.NoPos, false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if strings.HasPrefix(strings.ToLower(calleeName(n.Fun)), "emit") {
				raises = true
			}
			if isErrorText(n) {
				text = n.Pos()
			}
		case *ast.CompositeLit:
			if _, ok := n.Type.(*ast.MapType); !ok {
				return true
			}
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok && isErrorValue(kv.Value) {
					member = kv.Pos()
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if _, ok := lhs.(*ast.IndexExpr); ok && i < len(n.Rhs) && isErrorValue(n.Rhs[i]) {
					member = n.Pos()
				}
			}
		}
		return true
	})
	if member.IsValid() || !raises {
		return member
	}
	return text
}

// isErrorText reports whether call is err.Error(). A logger's Error takes
// arguments.
func isErrorText(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Error" && len(call.Args) == 0
}

// isErrorValue reports whether expr is an error by its name, or its text.
func isErrorValue(expr ast.Expr) bool {
	switch expr := expr.(type) {
	case *ast.CallExpr:
		return isErrorText(expr)
	case *ast.Ident:
		return expr.Name == "err" || expr.Name == "cause" || strings.HasSuffix(expr.Name, "Err")
	default:
		return false
	}
}

// opFuncSites runs match over every function of the OP's own packages and
// returns the positions it found, keyed by file and function name.
func opFuncSites(t *testing.T, match func(*ast.FuncDecl) token.Pos) map[string]token.Position {
	t.Helper()
	root := repoRoot(t)
	found := map[string]token.Position{}
	for _, dir := range []string{"internal", "op"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// op/rs serves an API and not the OP, so it has no audit stream.
				if name := d.Name(); name == "rs" || name == "testdata" || name == "storeadapter" || name == "testkit" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				if pos := match(fn); pos.IsValid() {
					found[filepath.ToSlash(rel)+" "+fn.Name.Name] = fset.Position(pos)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	return found
}

// serverErrorAnswer returns the position of the first call in fn that
// answers 500 or 503, or [token.NoPos].
func serverErrorAnswer(fn *ast.FuncDecl) token.Pos {
	pos := token.NoPos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if pos.IsValid() {
			return false
		}
		switch n := n.(type) {
		case *ast.CallExpr:
			name := calleeName(n.Fun)
			// A buffered writer only takes its initial status from the call.
			if name == "NewBufferedWriter" {
				return false
			}
			for _, arg := range n.Args {
				if isServerErrorStatus(arg) {
					pos = n.Pos()
				}
			}
		case *ast.AssignStmt:
			for _, value := range n.Rhs {
				if isServerErrorStatus(value) {
					pos = n.Pos()
				}
			}
		case *ast.ReturnStmt:
			for _, value := range n.Results {
				if isServerErrorStatus(value) {
					pos = n.Pos()
				}
			}
		case *ast.KeyValueExpr:
			if isServerErrorStatus(n.Value) {
				pos = n.Pos()
			}
		}
		return true
	})
	return pos
}

func calleeName(fun ast.Expr) string {
	switch fun := fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	default:
		return ""
	}
}

func isServerErrorStatus(expr ast.Expr) bool {
	switch expr := expr.(type) {
	case *ast.SelectorExpr:
		return expr.Sel.Name == "StatusInternalServerError" || expr.Sel.Name == "StatusServiceUnavailable"
	case *ast.BasicLit:
		return expr.Kind == token.INT && (expr.Value == "500" || expr.Value == "503")
	default:
		return false
	}
}
