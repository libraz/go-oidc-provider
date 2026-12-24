package authorizeendpoint_test

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// hookedStore runs hook before every transaction.
type hookedStore struct {
	*inmem.Store
	hook *func()
}

func (s hookedStore) BeginTx(ctx context.Context) (store.Tx, error) {
	(*s.hook)()
	return s.Store.BeginTx(ctx)
}

// The user signs in again, and no consent page runs because their grant covers
// the request. If the consent ends just before the code is stored, the sign-in
// must not record it anew.
func TestEndToEnd_ConsentEndsBeforeTheCompletion(t *testing.T) {
	t.Parallel()
	const subject = "user-1"
	for name, tc := range map[string]struct {
		change func(ctx context.Context, grants store.GrantStore, g *store.Grant) error
		want   string // error on the redirect, a code when empty
		left   int    // grants after the sign-in
	}{
		"consent stands": {
			change: func(context.Context, store.GrantStore, *store.Grant) error { return nil },
			left:   1,
		},
		"grant deleted": {
			change: func(ctx context.Context, grants store.GrantStore, g *store.Grant) error {
				if err := grants.Delete(ctx, g.ID); !errors.Is(err, store.ErrNotFound) {
					return err
				}
				return nil
			},
			want: "access_denied",
		},
		"scope cleared": {
			change: func(ctx context.Context, grants store.GrantStore, g *store.Grant) error {
				g.Scope = nil
				return grants.Save(ctx, g)
			},
			want: "access_denied", left: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			mem := inmem.New()
			hook := func() {}
			f := newE2EFlow(t, "rp-consent-ends", testkit.WithOptions(
				op.WithStore(hookedStore{mem, &hook}), op.WithUserStore(mem.Users()),
			))
			if err := mem.RegisterClient(ctx, f.rp); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			mem.PutUser(ctx, &store.User{Subject: subject})

			f.completeLogin(t, f.authorize(t, f.values()), subject)
			held, err := mem.Grants().ListBySubject(ctx, subject)
			if err != nil || len(held) != 1 {
				t.Fatalf("grants after the first sign-in = %v, %v, want one", held, err)
			}

			again := f.values()
			again.Set("prompt", "login")
			page := f.interactionURL(f.authorize(t, again))
			hook = func() {
				if err := tc.change(ctx, mem.Grants(), held[0]); err != nil {
					t.Errorf("change the grant: %v", err)
				}
			}
			resp, _ := f.submitSubject(t, page, subject)
			defer resp.Body.Close()
			location, err := resp.Location()
			if err != nil {
				t.Fatalf("status = %d without a Location: %v", resp.StatusCode, err)
			}
			answer := url.Values(location.Query())
			if answer.Get("error") != tc.want || (answer.Get("code") == "") != (tc.want != "") {
				t.Errorf("answer = %v, want error %q", answer, tc.want)
			}
			left, err := mem.Grants().ListBySubject(ctx, subject)
			if err != nil || len(left) != tc.left {
				t.Errorf("grants after the sign-in = %v, %v, want %d", left, err, tc.left)
			}
			if tc.want != "" && len(left) == 1 && len(left[0].Scope) != 0 {
				t.Errorf("the grant holds %v again", left[0].Scope)
			}
		})
	}
}
