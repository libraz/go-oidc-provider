package revocation_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/op/store"
)

// revocableChain accepts the chain revocation and records its start.
type revocableChain struct {
	*recordingRefreshStore
	revoked string
}

func (s *revocableChain) RevokeChain(_ context.Context, id string) error {
	s.revoked = id
	return nil
}

// TestRetire_NamesAnUnreadableAncestor retires a chain whose parent record
// cannot be read. The chain is retired from the presented token, and the fault
// is reported beside that; a parent that is gone reports nothing.
func TestRetire_NamesAnUnreadableAncestor(t *testing.T) {
	t.Parallel()

	down := errors.New("connection refused")
	for name, tc := range map[string]struct{ err, want error }{
		"store fault": {err: down, want: down},
		"reclaimed":   {err: store.ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tokens := &revocableChain{recordingRefreshStore: &recordingRefreshStore{
				byCredential: map[string]*store.RefreshToken{"leaf": refresh("leaf", "client", ptr("parent"))},
				handleErr:    map[string]error{"parent": tc.err},
			}}
			got := revocation.Retire(t.Context(), tokens, "leaf", nil)
			if !got.Retired() || got.FellBackToGrant() || tokens.revoked != "leaf" {
				t.Errorf("Retire = %+v from %q, want the chain retired from leaf", got, tokens.revoked)
			}
			if !errors.Is(got.AncestorErr, tc.want) {
				t.Errorf("AncestorErr = %v, want %v", got.AncestorErr, tc.want)
			}
		})
	}
}

// grantChain fails the chain revocation and records the grant one.
type grantChain struct {
	*recordingRefreshStore
	grants []string
}

func (s *grantChain) RevokeChain(context.Context, string) error {
	return errors.New("connection refused")
}

func (s *grantChain) RevokeByGrant(_ context.Context, id string) error {
	s.grants = append(s.grants, id)
	return nil
}

// TestRetire_KeysTheGrantOnItsOwnRead retires a chain for a caller that could
// not read the record. When the chain revocation fails too, the record the walk
// read names the grant, unless that grant is another client's.
func TestRetire_KeysTheGrantOnItsOwnRead(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		origin  store.RefreshTokenOrigin
		grants  int
		retired bool
	}{
		"own grant":     {grants: 1, retired: true},
		"foreign grant": {origin: store.RefreshOriginCustomGrant},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			leaf := refresh("leaf", "client", nil)
			leaf.GrantID, leaf.Origin = "grant", tc.origin
			tokens := &grantChain{recordingRefreshStore: &recordingRefreshStore{
				byCredential: map[string]*store.RefreshToken{"leaf": leaf},
			}}
			got := revocation.Retire(t.Context(), tokens, "leaf", nil)
			if got.Start != leaf || got.Retired() != tc.retired || len(tokens.grants) != tc.grants {
				t.Errorf("Retire = %+v with grants %v, want retired %v by %d grant revocations", got, tokens.grants, tc.retired, tc.grants)
			}
		})
	}
}
