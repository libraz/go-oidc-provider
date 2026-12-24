package tokens_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// foldingGrants answers every lookup with one grant, as a store does that
// takes two IDs for the same.
type foldingGrants struct {
	store.GrantStore

	grant *store.Grant
}

func (s foldingGrants) Find(context.Context, string) (*store.Grant, error) { return s.grant, nil }

// TestGrantOfAnotherIDIsAFault: a caller of FindGrant goes on without a grant,
// and an opaque token without one releases its recorded subject as it is.
func TestGrantOfAnotherIDIsAFault(t *testing.T) {
	t.Parallel()
	grants := foldingGrants{grant: &store.Grant{ID: "G-1", Subject: "other", ClientID: "rp"}}

	if g, err := tokens.FindGrant(t.Context(), grants, "g-1"); err == nil || errors.Is(err, store.ErrNotFound) || g != nil {
		t.Errorf("FindGrant = %+v, %v, want a fault", g, err)
	}
	if g, err := tokens.FindGrant(t.Context(), grants, "G-1"); err != nil || g != grants.grant {
		t.Errorf("FindGrant of its own ID = %+v, %v", g, err)
	}

	now := time.Unix(1_700_000_000, 0).UTC()
	st := inmem.New()
	if err := st.RegisterClient(t.Context(), &store.Client{ID: "rp"}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if err := st.OpaqueAccessTokens().Save(t.Context(), &store.OpaqueAccessToken{
		ID: "tok", GrantID: "g-1", Subject: "recorded", ClientID: "rp", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	_, err := tokens.ResolveOpaqueAccessToken(t.Context(), tokens.OpaqueAccessTokenLookup{
		Store: st.OpaqueAccessTokens(), Clients: st.Clients(), Grants: grants, SubjectProjector: prefixProjector,
	}, "tok", now)
	if !errors.Is(err, tokens.ErrOpaqueAccessTokenLookup) {
		t.Errorf("ResolveOpaqueAccessToken = %v, want ErrOpaqueAccessTokenLookup", err)
	}
}
