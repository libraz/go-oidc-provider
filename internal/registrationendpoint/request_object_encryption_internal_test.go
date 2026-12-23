//nolint:testpackage // drives the handler with Deps built by hand.
package registrationendpoint

import (
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRequestObjectEncryption_NeedsAKeyOfTheOP holds every way a client
// enters the registry to the algorithms the OP can decrypt.
func TestRequestObjectEncryption_NeedsAKeyOfTheOP(t *testing.T) {
	t.Parallel()

	const (
		alg      = "ECDH-ES+A256KW"
		document = "https://app.example.com/oauth/client-metadata.json"
		members  = `"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none",` +
			`"request_object_encryption_alg":"` + alg + `","request_object_encryption_enc":"A256GCM"`
	)
	entries := map[string]func(*testing.T, []string) (accepted bool, detail string){
		"update": func(t *testing.T, algs []string) (bool, string) {
			t.Helper()
			s, _ := newHangupStore(t)
			w := s.serve(t, Deps{RequestObjectEncryptionAlgs: algs}, http.MethodPut, "{"+members+"}")
			if w.Code != http.StatusOK && !strings.Contains(w.Body.String(), codeInvalidClientMetadata) {
				t.Errorf("refusal = %d %s, want invalid_client_metadata", w.Code, w.Body)
			}
			return w.Code == http.StatusOK, w.Body.String()
		},
		"metadata document": func(t *testing.T, algs []string) (bool, string) {
			t.Helper()
			_, err := ValidateClientMetadataDocument([]byte(`{"client_id":"`+document+`",`+members+`}`), document,
				MetadataDocumentOptions{RequestObjectEncryptionAlgs: algs})
			return outcome(err)
		},
		"static seed": func(t *testing.T, algs []string) (bool, string) {
			t.Helper()
			return outcome(ValidateStaticClient(store.Client{
				ID: "rp", RedirectURIs: []string{"https://rp.example.com/cb"}, PublicClient: true,
				GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
				TokenEndpointAuthMethod: "none", Source: store.ClientSourceStatic,
				RequestObjectEncryptionAlg: alg, RequestObjectEncryptionEnc: "A256GCM",
			}, StaticClientValidationOptions{
				AllowedGrantTypes: []string{"authorization_code"}, AllowedResponseTypes: []string{"code"}, RequestObjectEncryptionAlgs: algs,
			}))
		},
	}
	for name, enter := range entries {
		for _, tc := range []struct {
			name  string
			algs  []string
			admit bool
		}{
			{"unspecified", nil, true},
			{"key held", []string{alg}, true},
			{"key of another family", []string{"RSA-OAEP-256"}, false},
			{"no key", []string{}, false},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				if accepted, detail := enter(t, tc.algs); accepted != tc.admit {
					t.Errorf("accepted = %t (%s), want %t", accepted, detail, tc.admit)
				}
			})
		}
	}
}

func outcome(err error) (accepted bool, detail string) {
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}
