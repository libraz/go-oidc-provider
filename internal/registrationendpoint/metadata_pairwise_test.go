//nolint:testpackage // exercises the shared validator through each entry point.
package registrationendpoint

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestPairwise_NeedsAnHTTPSHost admits a sector taken from redirect URIs only
// when every one of them is https on one host: any other URI proves no
// control of a host, so it could borrow another client's sector.
func TestPairwise_NeedsAnHTTPSHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		uris  []string
		admit bool
	}{
		{"one host", []string{"https://rp.example.com/a", "https://rp.example.com/b"}, true},
		{"one host, two ports", []string{"https://RP.example.com/a", "https://rp.example.com:8443/b"}, true},
		{"private-use scheme only", []string{"com.example.app:/cb"}, false},
		{"private-use scheme with an authority", []string{"com.example.app://rp.example.com/cb"}, false},
		{"private-use scheme beside one host", []string{"com.example.app:/cb", "https://rp.example.com/a"}, false},
		{"loopback", []string{"http://127.0.0.1/cb"}, false},
		{"loopback beside one host", []string{"https://rp.example.com/a", "http://[::1]/cb"}, false},
		{"two hosts", []string{"https://rp.example.com/a", "https://other.example.com/a"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := ClientMetadata{SubjectType: store.SubjectModePairwise, RedirectURIs: tc.uris}
			if err := validatePairwiseMetadata(m, false); (err == nil) != tc.admit {
				t.Errorf("err = %v, want admitted = %t", err, tc.admit)
			}
			m.SectorIdentifierURI = "https://rp.example.com/sector.json"
			if err := validatePairwiseMetadata(m, false); err != nil {
				t.Errorf("with sector_identifier_uri: %v", err)
			}
		})
	}
}

// TestPairwise_EveryEntryPointNeedsAnHTTPSHost holds static seeds and client
// ID metadata documents to the rule /register applies.
func TestPairwise_EveryEntryPointNeedsAnHTTPSHost(t *testing.T) {
	t.Parallel()
	for name, uris := range map[string][]string{
		"authority in a private-use scheme": {"com.evil.app://victim.example/cb"},
		"hostless beside https":             {"com.evil.app:/cb", "https://victim.example/cb"},
		"loopback":                          {"http://127.0.0.1/cb"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seed := store.Client{
				ID: "native", RedirectURIs: uris, ApplicationType: "native", TokenEndpointAuthMethod: "none",
				GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
				SubjectType: store.SubjectModePairwise, Source: store.ClientSourceStatic,
			}
			opts := StaticClientValidationOptions{
				AllowedGrantTypes: []string{"authorization_code"}, AllowedResponseTypes: []string{"code"}, PairwiseEnabled: true,
			}
			if err := ValidateStaticClient(seed, opts); err == nil {
				t.Error("static seed accepted")
			}
			raw := documentJSON(t, map[string]any{
				"redirect_uris": uris, "application_type": "native", "subject_type": "pairwise",
			})
			requireDocumentRejected(t, raw, MetadataDocumentOptions{PairwiseEnabled: true}, codeInvalidClientMetadata)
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
		err := validateRedirectURIs([]string{"http://user@127.0.0.1:8080/cb"}, appType, false, false, false)
		if err == nil {
			t.Errorf("%s: loopback redirect_uri with userinfo accepted", appType)
		}
		err = validatePostLogoutRedirectURIs([]string{"http://user@127.0.0.1:8080/out"}, appType, false, false)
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
