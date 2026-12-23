package op_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
)

// TestStaticSeed_DefaultGrantsAtAnOPWithoutThem builds an OP that enables only
// authorization_code: the typed builders also default to refresh_token, so a
// seed may name a grant the OP lacks.
func TestStaticSeed_DefaultGrantsAtAnOPWithoutThem(t *testing.T) {
	t.Parallel()
	_, err := op.New(append(validBaseOptsWithInmem(t),
		op.WithGrants(grant.AuthorizationCode),
		op.WithStaticClients(op.PublicClient{ID: "spa", RedirectURIs: []string{"https://rp.example.com/cb"}}),
	)...)
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
}

// TestStaticSeed_BuildersHoldNoFeatureAlg fails when a typed builder gains a
// member dynamic registration holds against the discovery document: static
// clients then need the same rule.
func TestStaticSeed_BuildersHoldNoFeatureAlg(t *testing.T) {
	t.Parallel()
	for _, builder := range []op.ClientSeed{
		op.PublicClient{}, op.ConfidentialClient{}, op.PrivateKeyJWTClient{}, op.TLSClientAuthClient{}, op.SelfSignedTLSClientAuthClient{},
	} {
		typ := reflect.TypeOf(builder)
		for i := range typ.NumField() {
			name := typ.Field(i).Name
			if name == "TokenEndpointAuthSigningAlg" { // held against the client authentication rules
				continue
			}
			if strings.HasSuffix(name, "Alg") || strings.HasSuffix(name, "Enc") || name == "RequestURIs" {
				t.Errorf("%s.%s: validate it in ValidateStaticClient like a registration's member", typ.Name(), name)
			}
		}
	}
}
