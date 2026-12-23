package authorizeendpoint

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
)

type corruptGrantStore struct {
	findResult          *store.Grant
	findErr             error
	findBySubjectResult *store.Grant
	findBySubjectErr    error
	saved               *store.Grant
}

func (s *corruptGrantStore) Save(_ context.Context, grant *store.Grant) error {
	s.saved = grant
	return nil
}

func (s *corruptGrantStore) Find(context.Context, string) (*store.Grant, error) {
	return s.findResult, s.findErr
}

func (s *corruptGrantStore) FindBySubjectClient(
	context.Context,
	string,
	string,
) (*store.Grant, error) {
	return s.findBySubjectResult, s.findBySubjectErr
}

func (*corruptGrantStore) ListBySubject(context.Context, string) ([]*store.Grant, error) {
	return nil, nil
}

func (*corruptGrantStore) ListClientIDsBySubject(
	context.Context,
	string,
	string,
	int,
) (store.GrantClientPage, error) {
	return store.GrantClientPage{}, nil
}

func (*corruptGrantStore) Delete(context.Context, string) error { return store.ErrNotFound }
func (*corruptGrantStore) HasAny(context.Context) (bool, error) { return false, nil }

func TestReuseOrCreateGrant_RejectsCorruptLookupResults(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		result *store.Grant
	}{
		{name: "nil record"},
		{
			name: "empty id",
			result: &store.Grant{
				Subject:  "user-1",
				ClientID: "client-1",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			grants := &corruptGrantStore{findBySubjectResult: tc.result}
			_, _, err := reuseOrCreateGrant(context.Background(), resolved{
				Deps: Deps{Grants: grants},
			}, grantUpsert{
				Subject:  "user-1",
				ClientID: "client-1",
				Scope:    []string{"openid"},
				Now:      time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC),
			})
			if err == nil {
				t.Fatal("corrupt grant lookup was treated as absence")
			}
			if grants.saved != nil {
				t.Fatalf("corrupt lookup created replacement grant: %+v", grants.saved)
			}
		})
	}
}

// The grant of another subject or client is not found: a new grant is created
// and the other one is not written.
func TestReuseOrCreateGrant_GrantOfAnotherOwnerIsNotFound(t *testing.T) {
	t.Parallel()

	for name, other := range map[string]store.Grant{
		"subject": {ID: "grant-1", Subject: "USER-1", ClientID: "client-1", Scope: []string{"openid", "email"}},
		"client":  {ID: "grant-1", Subject: "user-1", ClientID: "CLIENT-1", Scope: []string{"openid", "email"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			grants := &corruptGrantStore{findBySubjectResult: &other}
			got, _, err := reuseOrCreateGrant(t.Context(), resolved{Deps: Deps{Grants: grants}}, grantUpsert{
				Subject:  "user-1",
				ClientID: "client-1",
				Scope:    []string{"openid"},
				Now:      time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC),
			})
			if err != nil {
				t.Fatalf("reuseOrCreateGrant: %v", err)
			}
			if grants.saved != got || got == &other || got.ID == other.ID {
				t.Fatalf("saved %+v, returned %+v; want one new grant", grants.saved, got)
			}
			if got.Subject != "user-1" || got.ClientID != "client-1" || !slices.Equal(got.Scope, []string{"openid"}) {
				t.Errorf("new grant = %+v, want the scope of this request for user-1 at client-1", got)
			}
		})
	}
}

// A store that brings back nothing, or the record of another ID, has not found
// the grant the client named. Only an error is the OP's fault.
func TestMutateManagedGrant_OnlyABackendErrorIsAServerFault(t *testing.T) {
	t.Parallel()

	injected := errors.New("injected managed grant lookup failure")
	for _, tc := range []struct {
		name     string
		result   *store.Grant
		err      error
		notFound bool
	}{
		{name: "backend fault", err: injected},
		{name: "nil record", notFound: true},
		{
			name: "same owner different id",
			result: &store.Grant{
				ID:       "other-grant",
				Subject:  "user-1",
				ClientID: "client-1",
			},
			notFound: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			grants := &corruptGrantStore{findResult: tc.result, findErr: tc.err}
			_, _, err := mutateManagedGrant(context.Background(), resolved{
				Deps: Deps{Grants: grants},
			}, grantUpsert{
				Subject:   "user-1",
				ClientID:  "client-1",
				GMAction:  gmActionMerge,
				GMGrantID: "grant-1",
				Now:       time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC),
			})
			if err == nil || errors.Is(err, errGrantNotOwned) != tc.notFound {
				t.Fatalf("err = %v, want errGrantNotOwned = %v", err, tc.notFound)
			}
		})
	}
}

func TestResolveSilentGrant_RejectsSameOwnerDifferentID(t *testing.T) {
	t.Parallel()

	grants := &corruptGrantStore{
		findResult: &store.Grant{
			ID:       "other-grant",
			Subject:  "user-1",
			ClientID: "client-1",
			Scope:    []string{"openid"},
		},
	}
	_, _, err := resolveSilentGrant(
		context.Background(),
		resolved{Deps: Deps{Grants: grants}},
		&authorize.Request{ClientID: "client-1", Scope: []string{"openid"}},
		authorizeHint{grant: &store.Grant{ID: "grant-1"}},
		grantAuthContext{},
	)
	if err == nil {
		t.Fatal("same-owner grant with a different ID was accepted")
	}
}

// TestReuseOrCreateGrant_NewAuthorizationDetailsAmendTheExistingGrant
// pins that a repeat authorization asking for details the record does
// not cover extends that record rather than minting a second one. A
// second row for the same (subject, client) is a grant the consent
// screen never shows and the user cannot revoke, while its refresh
// chain stays redeemable. Grant Management's create action, which does
// mint per authorization, dispatches before this function is reached.
func TestReuseOrCreateGrant_NewAuthorizationDetailsAmendTheExistingGrant(t *testing.T) {
	t.Parallel()

	existingDetail := map[string]any{"type": "account_information"}
	newDetail := map[string]any{"type": "payment_initiation", "amount": "100"}
	grants := &corruptGrantStore{
		findBySubjectResult: &store.Grant{
			ID:                   "grant-old",
			Subject:              "user-1",
			ClientID:             "client-1",
			Scope:                []string{"openid", "profile"},
			AuthorizationDetails: []map[string]any{existingDetail},
		},
	}
	result, _, err := reuseOrCreateGrant(context.Background(), resolved{
		Deps: Deps{Grants: grants},
	}, grantUpsert{
		Subject:              "user-1",
		ClientID:             "client-1",
		Scope:                []string{"openid", "profile"},
		AuthorizationDetails: []map[string]any{newDetail},
		Now:                  time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("reuseOrCreateGrant: %v", err)
	}
	if result.ID != "grant-old" {
		t.Fatalf("result.ID=%q; new authorization_details minted a second grant for the same "+
			"(subject, client) instead of extending the one the user can see", result.ID)
	}
	if len(result.AuthorizationDetails) != 2 {
		t.Fatalf("AuthorizationDetails=%v want existing + new", result.AuthorizationDetails)
	}
	if !authorizationDetailsCovered([]map[string]any{existingDetail, newDetail}, result) {
		t.Fatalf("result does not cover both details: %v", result.AuthorizationDetails)
	}
}

func TestMutateManagedGrant_EmptyAuthContextKeepsRecordedAuthentication(t *testing.T) {
	t.Parallel()

	authTime := time.Date(2026, 7, 24, 11, 0, 0, 0, time.UTC)
	for _, action := range []string{gmActionReplace, gmActionMerge} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			grants := &corruptGrantStore{findResult: &store.Grant{
				ID:       "grant-1",
				Subject:  "user-1",
				ClientID: "client-1",
				Scope:    []string{"openid"},
				AuthTime: authTime,
				ACR:      "urn:acr:2",
				AMR:      []string{"pwd"},
			}}
			g, _, err := mutateManagedGrant(context.Background(), resolved{Deps: Deps{Grants: grants}}, grantUpsert{
				Subject:   "user-1",
				ClientID:  "client-1",
				Scope:     []string{"openid", "email"},
				GMAction:  action,
				GMGrantID: "grant-1",
				Now:       time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC),
			})
			if err != nil {
				t.Fatalf("mutateManagedGrant: %v", err)
			}
			if !g.AuthTime.Equal(authTime) || g.ACR != "urn:acr:2" || len(g.AMR) != 1 || g.AMR[0] != "pwd" {
				t.Fatalf("recorded authentication overwritten by an empty context: %+v", g)
			}
		})
	}
}
