package inmem_test

import (
	"context"
	"os"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
)

// TestContractDetectsUnusableAnswers checks the harness against stores whose
// answers the library cannot work with. The harness has to say what is wrong:
// a panic of its own fails the case too, but tells the adapter's author nothing.
func TestContractDetectsUnusableAnswers(t *testing.T) {
	t.Parallel()
	child := os.Getenv(detectionChildEnv) != ""
	for _, tc := range []struct {
		name, failing, message string
		factory                func() contract.Factory
	}{
		{
			name:    "InitialAccessTokenWithoutItsHash",
			failing: "InitialAccessTokenStore/PutGet",
			message: "HashedValue not round-tripped",
			factory: func() contract.Factory {
				return brokenFactory(func(s *overriddenStore) {
					s.initial = hashlessInitialTokens{s.Store.InitialAccessTokens()}
				})
			},
		},
		{
			name:    "NeitherUserNorError",
			failing: "UserStore/FindByUsernameResolvesSameSubject",
			message: "neither a record nor an error",
			factory: func() contract.Factory {
				base := newFactory(contract.Reference)
				return func(t *testing.T) contract.Backend {
					t.Helper()
					b := base(t)
					passwords, ok := b.Users.(store.UserPasswordStore)
					if !ok {
						t.Fatalf("%T is no UserPasswordStore", b.Users)
					}
					b.Users = nilUsers{passwords}
					return b
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if child {
				contract.Run(t, tc.factory())
				return
			}
			assertChildFails(t, tc.failing, tc.message)
		})
	}
}

// hashlessInitialTokens leaves HashedValue out of what it returns.
type hashlessInitialTokens struct{ store.InitialAccessTokenStore }

func (s hashlessInitialTokens) GetByHash(ctx context.Context, hash string) (*store.InitialAccessToken, error) {
	rec, err := s.InitialAccessTokenStore.GetByHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	out := *rec
	out.HashedValue = ""
	return &out, nil
}

// nilUsers answers an unknown username with nil, nil.
type nilUsers struct{ store.UserPasswordStore }

func (s nilUsers) FindByUsername(ctx context.Context, username string) (*store.User, error) {
	u, err := s.UserPasswordStore.FindByUsername(ctx, username)
	if err != nil {
		return nil, nil //nolint:nilerr,nilnil // the defect under test
	}
	return u, nil
}
