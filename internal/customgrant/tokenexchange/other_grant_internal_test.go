package tokenexchange

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// foldingGrants finds the grant behind the id_token as it should and answers
// the lookup by ID with the grant of another one.
type foldingGrants struct {
	store.GrantStore

	other *store.Grant
}

func (s foldingGrants) Find(context.Context, string) (*store.Grant, error) { return s.other, nil }

// TestExchangeRefusesTheLineageOfAnotherGrant: the credentials would join the
// revocation lineage of another user, or of none.
func TestExchangeRefusesTheLineageOfAnotherGrant(t *testing.T) {
	t.Parallel()
	f := newIDJAGFixture(t, nil)
	f.h.grants = foldingGrants{f.h.grants, &store.Grant{ID: "GRANT-IDJAG", Subject: "another-user", ClientID: idjagClientID}}
	resp, err := f.h.Handle(t.Context(), f.request(t))
	if err == nil {
		t.Fatalf("issued under grant %q of %q", resp.GrantID, resp.GrantSubject)
	}
	if f.policy.last() != nil {
		t.Error("the policy was asked")
	}
}
