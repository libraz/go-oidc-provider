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
			got := revocation.Retire(t.Context(), tokens, "leaf", "grant")
			if !got.Retired() || got.FellBackToGrant() || tokens.revoked != "leaf" {
				t.Errorf("Retire = %+v from %q, want the chain retired from leaf", got, tokens.revoked)
			}
			if !errors.Is(got.AncestorErr, tc.want) {
				t.Errorf("AncestorErr = %v, want %v", got.AncestorErr, tc.want)
			}
		})
	}
}
