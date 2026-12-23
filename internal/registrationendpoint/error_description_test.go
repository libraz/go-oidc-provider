package registrationendpoint_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// hostileValue holds a character of every kind RFC 6749 §5.2 bars from an
// error_description, and is longer than any value the endpoint names in full.
const hostileValue = "\u9375\"\\\n\x01"

// TestRegister_DescriptionNamesClientValuesInTheAllowedSet sends a hostile
// value in each member a refusal names, and checks the characters of the
// answer.
func TestRegister_DescriptionNamesClientValuesInTheAllowedSet(t *testing.T) {
	t.Parallel()

	long := hostileValue + strings.Repeat("a", 300)
	const ec = `"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"`
	kid, err := json.Marshal(long)
	if err != nil {
		t.Fatalf("marshal kid: %v", err)
	}
	jwks := json.RawMessage(`{"keys":[{` + ec + `,"key_ops":["sign"],"kid":` + string(kid) + `}]}`)
	for name, tc := range map[string]struct {
		meta map[string]any
		want string
	}{
		"kid":           {map[string]any{"jwks": jwks}, "kid ???"},
		"grant type":    {map[string]any{"grant_types": []string{long}}, "grant_type ???"},
		"response type": {map[string]any{"response_types": []string{long}}, "response_type ???"},
		"auth method":   {map[string]any{"token_endpoint_auth_method": long}, "token_endpoint_auth_method ???"},
		"signing alg":   {map[string]any{"id_token_signed_response_alg": long}, "id_token_signed_response_alg ???"},
		"assertion alg": {map[string]any{"token_endpoint_auth_signing_alg": long}, "token_endpoint_auth_signing_alg ???"},
		"subject type":  {map[string]any{"subject_type": long}, "subject_type ???"},
		"post-logout":   {map[string]any{"post_logout_redirect_uris": []string{long}}, "post_logout_redirect_uris entry ???"},
		"encryption alg": {
			map[string]any{"id_token_encrypted_response_alg": long, "id_token_encrypted_response_enc": "A256GCM"},
			"id_token_encrypted_response_alg ???",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{})
			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
			meta := map[string]any{"redirect_uris": []string{"https://rp.test.invalid/callback"}}
			for k, v := range tc.meta {
				meta[k] = v
			}
			resp := f.post(t, meta, iat)
			raw, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			var body struct {
				Description string `json:"error_description"`
			}
			if err := json.Unmarshal(raw, &body); err != nil || resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s, err = %v; want a 400 error", resp.StatusCode, raw, err)
			}
			if !strings.Contains(body.Description, tc.want) {
				t.Errorf("error_description = %q, want it to contain %q", body.Description, tc.want)
			}
			if i := strings.IndexFunc(body.Description, barredInDescription); i >= 0 {
				t.Errorf("error_description = %q holds a barred character at byte %d", body.Description, i)
			}
			if len(body.Description) > 300 {
				t.Errorf("error_description is %d bytes long; the client's value was not cut", len(body.Description))
			}
		})
	}
}

func barredInDescription(r rune) bool { return r < 0x20 || r > 0x7E || r == '"' || r == '\\' }

// libraryText lists the expressions a rejection message may join without
// httpx.EchoValue: their values are set by this package or by the embedder,
// never by the client.
var libraryText = []string{
	"field", "algField", "encField", "surface.field", "surface.refusal", "requirement.field",
	"problem", "opAlg", "tlsClientAuthMatcherFields", "err.Error", "msg", "msgs.withLocalhost", "msgs.ipOnly",
	"profile.profileName", "staticSeedTypeHint", "name", "t.name", "strconv.Itoa",
}

// TestRejectionMessages_EchoClientValues reads the package source: a value
// joined into a rejection message is either library text or goes through
// httpx.EchoValue.
func TestRejectionMessages_EchoClientValues(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(i fs.FileInfo) bool { return !strings.HasSuffix(i.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	joined := 0
	check := func(e ast.Expr) {
		for _, op := range operands(e) {
			name := exprName(op)
			if name == "httpx.EchoValue" {
				joined++
				continue
			}
			if !slices.Contains(libraryText, name) {
				t.Errorf("%s: %s is joined into a rejection message without httpx.EchoValue", fset.Position(op.Pos()), name)
			}
		}
	}
	for _, file := range pkgs["registrationendpoint"].Files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				switch exprName(n) {
				case "errInvalidClientMetadata", "errInvalidRedirectURI", "msgs.newErr":
					check(n.Args[0])
				}
			case *ast.AssignStmt:
				if exprName(n.Lhs[0]) == "msg" {
					check(n.Rhs[0])
				}
			}
			return true
		})
	}
	if joined < 15 {
		t.Errorf("found %d values passed through httpx.EchoValue, want at least 15; the scan stopped matching", joined)
	}
}

// operands returns the non-literal terms of a string concatenation.
func operands(e ast.Expr) []ast.Expr {
	switch e := e.(type) {
	case *ast.BasicLit:
		return nil
	case *ast.BinaryExpr:
		return append(operands(e.X), operands(e.Y)...)
	default:
		return []ast.Expr{e}
	}
}

// exprName spells an identifier, a selector, or the function of a call.
func exprName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprName(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		return exprName(e.Fun)
	default:
		return "an expression"
	}
}
