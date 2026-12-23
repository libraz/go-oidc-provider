package op_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
)

// probedMethods are the methods a page can send with fetch.
var probedMethods = []string{
	http.MethodDelete, http.MethodGet, http.MethodHead, http.MethodPatch, http.MethodPost, http.MethodPut,
}

// servedMethods reads the methods a route serves off its 405 response.
func servedMethods(tb testing.TB, provider *op.Provider, path string, cookies ...*http.Cookie) []string {
	tb.Helper()
	req := httptest.NewRequestWithContext(tb.Context(), http.MethodTrace, validIssuer+path, http.NoBody)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	provider.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		tb.Fatalf("TRACE %s: status = %d, want 405", path, rec.Code)
	}
	served := strings.Split(rec.Header().Get("Allow"), ", ")
	slices.Sort(served)
	return served
}

// preflightedMethods asks path about every probed method from an allowlisted
// origin and returns the admitted ones. Each admitting response must also
// list the method.
func preflightedMethods(tb testing.TB, provider *op.Provider, path string) []string {
	tb.Helper()
	var admitted []string
	for _, method := range probedMethods {
		req := httptest.NewRequestWithContext(tb.Context(), http.MethodOptions, validIssuer+path, http.NoBody)
		req.Header.Set("Origin", ceremonyUIOrigin)
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", "authorization")
		rec := httptest.NewRecorder()
		provider.ServeHTTP(rec, req)
		listed := slices.Contains(strings.Split(rec.Header().Get("Access-Control-Allow-Methods"), ", "), method)
		// The public profile answers every preflight; the browser reads the list.
		if rec.Code == http.StatusNoContent && listed {
			admitted = append(admitted, method)
		}
	}
	return admitted
}

// TestCORSRoutes_PreflightAdmitsServedMethods walks every route of a fully
// enabled provider. A method the route serves and its preflight refuses is
// unreachable from a browser on an allowlisted origin.
func TestCORSRoutes_PreflightAdmitsServedMethods(t *testing.T) {
	t.Parallel()

	staticDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(staticDir, "assets"), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	everything := []op.Option{
		op.WithGrants(grant.AuthorizationCode, grant.RefreshToken, grant.DeviceCode),
		op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubHintResolver{}}),
		op.WithFeature(feature.PAR), op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
		op.WithDynamicRegistration(op.DynamicRegistration{Open: true}),
		op.WithSharedSignals(),
		op.WithProtectedResources(op.ProtectedResource{Resource: "https://api.example.com"}),
	}
	manage := func(actions ...op.GrantManagementAction) op.Option {
		return op.WithGrantManagement(op.GrantManagement{Actions: actions})
	}
	// Reached by navigation only, so they carry no CORS layer.
	navigated := []string{"/oidc/auth", "/login/{uid}"}

	for _, tc := range []struct {
		name string
		opts []op.Option
	}{
		{"html", append(slices.Clone(everything), manage(op.GrantActionQuery, op.GrantActionRevoke))},
		{"spa", append(slices.Clone(everything), manage(op.GrantActionQuery),
			op.WithUI(op.SPAUI{LoginMount: "/login", StaticDir: staticDir}))},
		{"revoke only", []op.Option{manage(op.GrantActionRevoke)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			provider := ceremonyCORSProvider(t, tc.opts...)
			for _, pattern := range provider.Routes() {
				path := concreteRoutePath(pattern)
				if slices.Contains(navigated, pattern) {
					if got := preflightedMethods(t, provider, path); len(got) != 0 {
						t.Errorf("%s: preflight admits %v, want none", pattern, got)
					}
					continue
				}
				var served []string
				switch pattern {
				case "/oidc/interaction/{uid}":
					// Only a live ceremony gets past the cookie check to the 405.
					livePath, cookies := stageInteraction(t, provider)
					served = servedMethods(t, provider, livePath, cookies...)
				case "/login/state/{uid}":
					shell, cookies := stageInteractionAt(t, provider, "/login/")
					livePath := "/login/state/" + strings.TrimPrefix(shell, "/login/")
					served = servedMethods(t, provider, livePath, cookies...)
				default:
					served = servedMethods(t, provider, path)
				}
				admitted := preflightedMethods(t, provider, path)
				if !slices.Equal(served, admitted) {
					t.Errorf("%s: serves %v, preflight admits %v", pattern, served, admitted)
				}
			}
		})
	}
}
