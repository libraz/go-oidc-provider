//nolint:testpackage // exercises the shared validator through each entry point.
package registrationendpoint

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestPairwise_NeedsADerivableSector holds the registration rule to the one
// subject generation applies: a client accepted here must not fail at its
// first token.
func TestPairwise_NeedsADerivableSector(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		uris  []string
		admit bool
	}{
		{"one host", []string{"https://rp.example.com/a", "https://rp.example.com/b"}, true},
		{"private-use scheme only", []string{"com.example.app:/cb"}, false},
		{"private-use scheme beside one host", []string{"com.example.app:/cb", "https://rp.example.com/a"}, true},
		{"two hosts", []string{"https://rp.example.com/a", "https://other.example.com/a"}, false},
		{"two hosts around a private-use scheme", []string{"https://rp.example.com/a", "com.example.app:/cb", "https://other.example.com/a"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := ClientMetadata{SubjectType: store.SubjectModePairwise, RedirectURIs: tc.uris}
			if err := validatePairwiseMetadata(m); (err == nil) != tc.admit {
				t.Errorf("err = %v, want admitted = %t", err, tc.admit)
			}
		})
	}
}

// TestPairwise_StaticSeedWithoutRedirectURIs seeds a client of a grant that
// uses no redirect URI: only sector_identifier_uri can give it a sector.
func TestPairwise_StaticSeedWithoutRedirectURIs(t *testing.T) {
	t.Parallel()
	const ciba = "urn:openid:params:grant-type:ciba"
	seed := store.Client{
		ID: "ciba", GrantTypes: []string{ciba}, TokenEndpointAuthMethod: "client_secret_basic",
		SubjectType: store.SubjectModePairwise, Source: store.ClientSourceStatic,
	}
	opts := StaticClientValidationOptions{AllowedGrantTypes: []string{ciba}, PairwiseEnabled: true}
	if err := ValidateStaticClient(seed, opts); err == nil {
		t.Error("seed without a sector accepted")
	}
	seed.SectorIdentifierURI = "https://rp.example.com/sector.json"
	if err := ValidateStaticClient(seed, opts); err != nil {
		t.Errorf("seed with sector_identifier_uri: %v", err)
	}
}

func TestLoopbackRedirect_RefusesUserinfo(t *testing.T) {
	t.Parallel()
	for _, appType := range []string{"web", "native"} {
		err := validateRedirectURIs([]string{"http://user@127.0.0.1:8080/cb"}, appType, false, false)
		if err == nil {
			t.Errorf("%s: loopback redirect_uri with userinfo accepted", appType)
		}
		err = validatePostLogoutRedirectURIs([]string{"http://user@127.0.0.1:8080/out"}, appType, false)
		if err == nil {
			t.Errorf("%s: loopback post_logout_redirect_uri with userinfo accepted", appType)
		}
	}
}

func TestMetadataDocument_RequireSignedRequestObject(t *testing.T) {
	t.Parallel()
	raw := documentJSON(t, map[string]any{"require_signed_request_object": true})
	requireDocumentRejected(t, raw, MetadataDocumentOptions{}, codeInvalidClientMetadata)
	if _, err := ValidateClientMetadataDocument(raw, testDocumentURL, MetadataDocumentOptions{RequireSignedRequestObject: true}); err != nil {
		t.Errorf("OP that requires signed requests of every client: %v", err)
	}
}
