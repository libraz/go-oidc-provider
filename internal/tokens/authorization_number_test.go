package tokens_test

import (
	"encoding/json"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// A live token keeps an element whose number the store of the grant spells
// another way, and loses one whose value the grant does not hold.
func TestResolveAuthorization_ComparesNumbersByValue(t *testing.T) {
	t.Parallel()
	details := func(values ...string) []map[string]any {
		out := make([]map[string]any, len(values))
		for i, v := range values {
			out[i] = map[string]any{"type": "payment", "amount": json.Number(v)}
		}
		return out
	}
	own := tokens.Authorization{AuthorizationDetails: details("10.50", "9007199254740993")}
	got := tokens.ResolveAuthorization(own, true,
		&store.Grant{ClientID: "rp", AuthorizationDetails: details("10.5", "9007199254740992")}, "rp").AuthorizationDetails
	if len(got) != 1 || got[0]["amount"] != json.Number("10.50") {
		t.Errorf("kept %v, want the element with 10.50 alone", got)
	}
}
