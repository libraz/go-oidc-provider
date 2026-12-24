package authorizeendpoint_test

import (
	"context"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// hookedStore runs hook before every transaction.
type hookedStore struct {
	*inmem.Store
	hook   *func()
	vanish *atomic.Bool
}

func (s *hookedStore) BeginTx(ctx context.Context) (store.Tx, error) {
	(*s.hook)()
	tx, err := s.Store.BeginTx(ctx)
	if err != nil || s.vanish == nil {
		return tx, err
	}
	return vanishingTx{tx, s.vanish}, nil
}

// vanishingTx loses the grant once the transaction has read it, on a store
// that locks nothing it reads: the next read finds none, and writing the grant
// that was read is a conflict.
type vanishingTx struct {
	store.Tx
	read *atomic.Bool
}

func (tx vanishingTx) Grants() store.GrantStore { return vanishingGrants{tx.Tx.Grants(), tx.read} }

type vanishingGrants struct {
	store.GrantStore
	read *atomic.Bool
}

func (g vanishingGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	if g.read.Load() {
		return nil, store.ErrNotFound
	}
	found, err := g.GrantStore.FindBySubjectClient(ctx, subject, clientID)
	g.read.Store(err == nil)
	return found, err
}

func (g vanishingGrants) Save(ctx context.Context, grant *store.Grant) error {
	_, err := g.Find(ctx, grant.ID)
	if err == nil && g.read.Load() {
		return store.ErrConflict
	}
	return g.GrantStore.Save(ctx, grant)
}

// The user signs in again, and no consent page runs because their grant covers
// the request. If the consent ends just before the code is stored, the sign-in
// must not record it anew.
func TestEndToEnd_ConsentEndsBeforeTheCompletion(t *testing.T) {
	t.Parallel()
	const subject = "user-1"
	deleted := func(ctx context.Context, grants store.GrantStore, g *store.Grant) error {
		if err := grants.Delete(ctx, g.ID); !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	}
	for name, tc := range map[string]struct {
		change func(ctx context.Context, grants store.GrantStore, g *store.Grant) error
		inTx   bool   // the change follows the first read of the transaction
		want   string // error on the redirect, a code when empty
		left   int    // grants after the sign-in
	}{
		"consent stands": {
			change: func(context.Context, store.GrantStore, *store.Grant) error { return nil },
			left:   1,
		},
		"grant deleted": {
			change: deleted,
			want:   "access_denied",
		},
		"grant deleted after it was read": {
			change: deleted, inTx: true,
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
			hook, read := func() {}, &atomic.Bool{}
			backing := &hookedStore{Store: mem, hook: &hook}
			f := newE2EFlow(t, "rp-consent-ends", testkit.WithOptions(
				op.WithStore(backing), op.WithUserStore(mem.Users()),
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
			if tc.inTx {
				backing.vanish = read
			}
			hook = func() {
				if tc.inTx && !read.Load() {
					return
				}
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
