package op_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestWithProtectedResources_EscapedPathIsServedLiterally requires a
// resource path holding a space or the router's wildcard syntax to be
// served at exactly its own metadata path.
func TestWithProtectedResources_EscapedPathIsServedLiterally(t *testing.T) {
	t.Parallel()

	const prefix = "/.well-known/oauth-protected-resource"
	for name, tc := range map[string]struct{ resource, served string }{
		"escaped space":     {"https://api.example.com/a%20b", "/a%20b"},
		"escaped open":      {"https://api.example.com/%7B", "/%7B"},
		"escaped wildcard":  {"https://api.example.com/%7Bx%7D", "/%7Bx%7D"},
		"literal open":      {"https://api.example.com/{", "/%7B"},
		"literal wildcard":  {"https://api.example.com/{x}", "/%7Bx%7D"},
		"trailing wildcard": {"https://api.example.com/%7Bx...%7D", "/%7Bx...%7D"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, err := op.New(append(validBaseOpts(t),
				op.WithProtectedResources(op.ProtectedResource{Resource: tc.resource}))...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for path, want := range map[string]int{
				prefix + tc.served: http.StatusOK,
				prefix + "/other":  http.StatusNotFound,
			} {
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
				if rec.Code != want {
					t.Errorf("GET %s status = %d, want %d", path, rec.Code, want)
				}
			}
		})
	}
}

// TestWithProtectedResources_RejectsUnservableOrSharedPath covers the
// paths the router cannot serve and two spellings of one route.
func TestWithProtectedResources_RejectsUnservableOrSharedPath(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		resources []string
		want      string
	}{
		"empty segment":       {[]string{"https://api.example.com/a//b"}, "empty or dot path segment"},
		"dot segment":         {[]string{"https://api.example.com/a/%2E%2E/b"}, "empty or dot path segment"},
		"two spellings":       {[]string{"https://a.example/x%2Dy", "https://b.example/x-y"}, "same metadata path"},
		"trailing slash twin": {[]string{"https://a.example/x/", "https://b.example/x"}, "same metadata path"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var resources []op.ProtectedResource
			for _, r := range tc.resources {
				resources = append(resources, op.ProtectedResource{Resource: r})
			}
			_, err := op.New(append(validBaseOpts(t), op.WithProtectedResources(resources...))...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
