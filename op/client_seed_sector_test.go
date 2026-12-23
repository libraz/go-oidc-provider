package op_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
)

// sectorSeeds returns every seed type with redirect URIs on two hosts, which
// a pairwise client may register only with a SectorIdentifierURI.
func sectorSeeds(t *testing.T, subjectType, sector string) map[string]op.ClientSeed {
	t.Helper()
	uris := []string{"https://a.example.com/cb", "https://b.example.com/cb"}
	scopes := []string{"openid"}
	return map[string]op.ClientSeed{
		"PublicClient": op.PublicClient{
			ID: "rp", RedirectURIs: uris, Scopes: scopes, SubjectType: subjectType, SectorIdentifierURI: sector,
		},
		"ConfidentialClient": op.ConfidentialClient{
			ID: "rp", Secret: "a-secret-for-the-sector-test-0123456789", RedirectURIs: uris, Scopes: scopes,
			SubjectType: subjectType, SectorIdentifierURI: sector,
		},
		"PrivateKeyJWTClient": op.PrivateKeyJWTClient{
			ID: "rp", JWKS: validStaticJWKS(t), RedirectURIs: uris, Scopes: scopes,
			SubjectType: subjectType, SectorIdentifierURI: sector,
		},
		"TLSClientAuthClient": op.TLSClientAuthClient{
			ID: "rp", SANDNS: "rp.example.com", RedirectURIs: uris, Scopes: scopes,
			SubjectType: subjectType, SectorIdentifierURI: sector,
		},
		"SelfSignedTLSClientAuthClient": op.SelfSignedTLSClientAuthClient{
			ID: "rp", JWKS: validStaticJWKS(t), RedirectURIs: uris, Scopes: scopes,
			SubjectType: subjectType, SectorIdentifierURI: sector,
		},
	}
}

// TestWithStaticClients_SectorIdentifierURI holds every seed type to the rule
// of registration, without a request to the named host: the domain does not
// resolve.
func TestWithStaticClients_SectorIdentifierURI(t *testing.T) {
	t.Parallel()
	const valid = "https://sector.invalid/uris.json"
	for name, tc := range map[string]struct{ subjectType, sector, wantErr string }{
		"pairwise":                      {"pairwise", valid, ""},
		"pairwise without the field":    {"pairwise", "", "SectorIdentifierURI"},
		"public":                        {"public", valid, ""},
		"no subject type":               {"", valid, ""},
		"public, not https":             {"public", "http://sector.invalid/uris.json", "sector_identifier_uri"},
		"pairwise, not https":           {"pairwise", "http://sector.invalid/uris.json", "sector_identifier_uri"},
		"pairwise, no host":             {"pairwise", "https:///uris.json", "sector_identifier_uri"},
		"pairwise, relative":            {"pairwise", "uris.json", "sector_identifier_uri"},
		"pairwise, with a fragment":     {"pairwise", valid + "#a", "sector_identifier_uri"},
		"pairwise, over the size limit": {"pairwise", valid + "?" + strings.Repeat("a", 65535), "sector_identifier_uri"},
	} {
		for seedType, seed := range sectorSeeds(t, tc.subjectType, tc.sector) {
			t.Run(name+"/"+seedType, func(t *testing.T) {
				t.Parallel()
				_, err := op.New(append(validBaseOptsWithInmem(t),
					op.WithFeature(feature.MTLS), op.WithPairwiseSubject([]byte(strings.Repeat("s", 32))), op.WithStaticClients(seed))...)
				switch {
				case tc.wantErr == "" && err != nil:
					t.Errorf("op.New: %v", err)
				case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
					t.Errorf("op.New = %v, want an error naming %s", err, tc.wantErr)
				}
			})
		}
	}
}
