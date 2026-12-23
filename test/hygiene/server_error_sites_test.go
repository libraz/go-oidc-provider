package hygiene_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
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
				if pos := serverErrorAnswer(fn.Body); pos.IsValid() {
					found[filepath.ToSlash(rel)+" "+fn.Name.Name] = fset.Position(pos)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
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

// serverErrorAnswer returns the position of the first call in body that
// answers 500 or 503, or [token.NoPos].
func serverErrorAnswer(body *ast.BlockStmt) token.Pos {
	pos := token.NoPos
	ast.Inspect(body, func(n ast.Node) bool {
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
