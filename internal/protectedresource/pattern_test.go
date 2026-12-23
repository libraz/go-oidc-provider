package protectedresource_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/protectedresource"
)

// TestMetadataPath_ServesTheResourcePath mounts each path and requests the
// URL a client derives from the resource identifier.
func TestMetadataPath_ServesTheResourcePath(t *testing.T) {
	t.Parallel()
	const prefix = protectedresource.WellKnownPrefix
	for _, tc := range []struct{ resource, path, request string }{
		{"https://api.example.com", prefix, prefix},
		{"https://api.example.com/", prefix, prefix},
		{"https://api.example.com/orders", prefix + "/orders", prefix + "/orders"},
		{"https://api.example.com/orders/", prefix + "/orders", prefix + "/orders"},
		{"https://api.example.com/%7Bid%7D", prefix + "/%7Bid%7D", prefix + "/%7Bid%7D"},
		{"https://api.example.com/{id}", prefix + "/%7Bid%7D", prefix + "/%7Bid%7D"},
		{"https://api.example.com/{$}", prefix + "/%7B$%7D", prefix + "/%7B$%7D"},
		{"https://api.example.com/a%2Fb", prefix + "/a%2Fb", prefix + "/a%2Fb"},
		{"https://api.example.com/a%20b", prefix + "/a%20b", prefix + "/a%20b"},
		{"https://api.example.com/%6frders", prefix + "/orders", prefix + "/%6frders"},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			t.Parallel()
			path, err := protectedresource.MetadataPath(tc.resource)
			if err != nil {
				t.Fatalf("MetadataPath: %v", err)
			}
			if path != tc.path {
				t.Errorf("path = %q, want %q", path, tc.path)
			}
			mux := http.NewServeMux()
			mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://op.example.com"+tc.request, http.NoBody))
			if w.Code != http.StatusNoContent {
				t.Errorf("GET %s = %d, want the metadata handler", tc.request, w.Code)
			}
		})
	}
}

func TestMetadataPath_RefusesUnreachablePaths(t *testing.T) {
	t.Parallel()
	for _, resource := range []string{
		"https://api.example.com//orders",
		"https://api.example.com/a//b",
		"https://api.example.com/a/../b",
		"https://api.example.com/./a",
		"https://api.example.com/%2e%2e/a",
	} {
		if path, err := protectedresource.MetadataPath(resource); !errors.Is(err, protectedresource.ErrUnservablePath) {
			t.Errorf("MetadataPath(%q) = %q, %v; want ErrUnservablePath", resource, path, err)
		}
	}
}

// TestBuild_PublishesTheCanonicalResource keeps the document's identifier
// equal to the "aud" the OP issues for the same resource.
func TestBuild_PublishesTheCanonicalResource(t *testing.T) {
	t.Parallel()
	doc := protectedresource.Build(protectedresource.Input{Resource: "https://API.example.com:443/orders/"})
	if want := "https://api.example.com/orders"; doc.Resource != want {
		t.Errorf("resource = %q, want %q", doc.Resource, want)
	}
}
