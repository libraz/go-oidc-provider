package tokens_test

import (
	"encoding/json"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Whatever spelling the token's record and its grant hold, the resolved details
// carry the canonical one.
func TestResolveAuthorization_ReturnsCanonicalNumbers(t *testing.T) {
	t.Parallel()
	details := func(amount string) []map[string]any {
		return []map[string]any{{"type": "payment", "amount": json.Number(amount)}}
	}
	grant := &store.Grant{ClientID: "client", AuthorizationDetails: details("1e2")}
	for name, tc := range map[string]struct {
		own      []map[string]any
		recorded bool
		grant    *store.Grant
	}{
		"narrowed by the grant": {details("100.00"), true, grant},
		"taken from the grant":  {nil, false, grant},
		"no grant":              {details("100.00"), true, nil},
	} {
		got := tokens.ResolveAuthorization(tokens.Authorization{AuthorizationDetails: tc.own}, tc.recorded, tc.grant, "client")
		if len(got.AuthorizationDetails) != 1 || got.AuthorizationDetails[0]["amount"] != json.Number("100") {
			t.Errorf("%s: %v, want amount 100", name, got.AuthorizationDetails)
		}
	}
}
