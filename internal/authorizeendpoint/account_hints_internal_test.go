package authorizeendpoint

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestStampAccountHints covers every way of naming the End-User against
// every login_hint and directory state. While the sign-in is locked, the
// prompt may carry only the username of the account a verified hint names.
func TestStampAccountHints(t *testing.T) {
	t.Parallel()

	// No page can show this username as it is, so a lock does not carry it.
	const spoofed = "al\u202Eice"
	ctx := context.Background()
	clients := inmem.New()
	if err := clients.RegisterClient(ctx, &store.Client{ID: "rp", SubjectType: "pairwise"}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	directory := func(_ context.Context, username string) (*store.User, error) {
		subject, ok := map[string]string{"alice": "account-a", "bob": "account-b", spoofed: "account-a"}[username]
		if !ok {
			return nil, store.ErrNotFound
		}
		return &store.User{Subject: subject}, nil
	}
	lookups := map[string]func(context.Context, string) (*store.User, error){
		"unwired": nil,
		"working": directory,
		"failing": func(context.Context, string) (*store.User, error) { return nil, errors.New("backend down") },
	}
	const named = "pairwise-account-a"
	subSpec := func(spec authorize.ClaimSpec) *authorize.ClaimsRequest {
		return &authorize.ClaimsRequest{IDToken: map[string]authorize.ClaimSpec{"sub": spec}}
	}
	for source, req := range map[string]authorize.RequestSnapshot{
		"nobody":         {},
		"id_token_hint":  {IDTokenHintSubject: named},
		"sub value":      {Claims: subSpec(authorize.ClaimSpec{Value: named})},
		"one sub values": {Claims: subSpec(authorize.ClaimSpec{Values: []any{named}})},
		"two sub values": {Claims: subSpec(authorize.ClaimSpec{Values: []any{named, "other"}})},
	} {
		for lookup, find := range lookups {
			for _, loginHint := range []string{"", "alice", "bob", "stranger", spoofed} {
				deps := resolved{Deps: Deps{
					Clients:        clients,
					UserByUsername: find,
					SubjectProjector: func(_ context.Context, raw string, _ *store.Client) (string, error) {
						return "pairwise-" + raw, nil
					},
				}}
				req.ClientID, req.LoginHint = "rp", loginHint
				prompt := interaction.Prompt{Data: interaction.PasswordPromptData{}}
				stampAccountHints(ctx, deps, &prompt, authorize.RequestState{Library: req})

				want := interaction.PasswordPromptData{UsernameHint: loginHint}
				if source != "nobody" && !strings.HasPrefix(source, "two") {
					want = interaction.PasswordPromptData{IDTokenHintSub: named, IDTokenHintLocked: true}
					if source == "id_token_hint" && lookup == "working" && loginHint == "alice" {
						want.UsernameHint = "alice"
					}
				}
				if prompt.Data != want {
					t.Errorf("%s, %s lookup, login_hint=%q: %+v want %+v", source, lookup, loginHint, prompt.Data, want)
				}
			}
		}
	}
}
