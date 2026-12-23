package registrationendpoint_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
)

// TestValidateClientMetadataDocument_HTTPSRedirectRequired holds a fetched
// document to the redirect_uri scheme rule. A document that names no
// application_type and lists only loopback URIs is a native client.
func TestValidateClientMetadataDocument_HTTPSRedirectRequired(t *testing.T) {
	t.Parallel()

	const (
		document = "https://rp.example.com/client"
		loopback = `"redirect_uris":["http://127.0.0.1:9090/cb"]`
		mixed    = `"redirect_uris":["http://127.0.0.1:9090/cb","https://rp.example.com/cb"]`
	)
	for members, refused := range map[string]bool{
		`"application_type":"web",` + loopback: true,
		mixed:                                  true,
		`"application_type":"native",` + loopback: false,
		loopback: false,
	} {
		for _, required := range []bool{false, true} {
			_, err := registrationendpoint.ValidateClientMetadataDocument(
				[]byte(`{"client_id":"`+document+`",`+members+`}`), document,
				registrationendpoint.MetadataDocumentOptions{HTTPSRedirectRequired: required},
			)
			var coded interface{ ErrorCode() string }
			switch {
			case refused && required:
				if !errors.As(err, &coded) || coded.ErrorCode() != "invalid_redirect_uri" {
					t.Errorf("%s: error = %v, want invalid_redirect_uri", members, err)
				}
			case err != nil:
				t.Errorf("%s with required=%v: %v", members, required, err)
			}
		}
	}
}
