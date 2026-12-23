package op_test

import (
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
