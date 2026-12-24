package revocation_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

var errGrantStoreDown = errors.New("grant store down")

// The stores below refuse a context that has ended, as a database does and
// inmem does not.

// grantDeleteHook runs during while the record is being deleted, and answers
// a completed deletion with err.
type grantDeleteHook struct {
	store.GrantStore
	during func()
	err    error
}

func (s grantDeleteHook) Delete(ctx context.Context, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := s.GrantStore.Delete(ctx, id); err != nil {
		return err
	}
	s.during()
	return s.err
}

// refreshSweepFault fails every refresh sweep once down is true.
type refreshSweepFault struct {
	store.RefreshTokenStore
	down *bool
}

func (s refreshSweepFault) RevokeByGrant(ctx context.Context, grantID string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if *s.down {
		return errGrantStoreDown
	}
	return s.RefreshTokenStore.RevokeByGrant(ctx, grantID)
}

// tombstones refuses to write one for a caller that has left.
type tombstones struct{ store.GrantRevocationStore }

func (s tombstones) RevokeGrant(ctx context.Context, t store.GrantTombstone) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return s.GrantRevocationStore.RevokeGrant(ctx, t)
}

// Until the record of a grant is gone, a code can be issued under it. The
// grant must be closed for that code when RevokeGrant returns.
func TestRevokeGrant_ClosesTheGrantForWhatWasIssuedBeforeTheDeletion(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		callerLeaves bool // while the record is being deleted
		deleteErr    error
		sweepDown    bool // from the deletion on
		wantErr      string
	}{
		"plain":                             {},
		"caller leaves":                     {callerLeaves: true},
		"record deleted by another":         {deleteErr: store.ErrNotFound},
		"deletion took effect and reported": {deleteErr: errGrantStoreDown, wantErr: "delete grant: grant store down"},
		"second sweep fails": {
			sweepDown: true,
			wantErr:   "teardown after the grant was deleted: refresh_tokens: grant store down",
		},
	} {
		for _, strategy := range []store.AccessTokenRevocationStrategy{
			store.RevocationStrategyGrantTombstone, store.RevocationStrategyJTIRegistry, store.RevocationStrategyNone,
		} {
			t.Run(name+"/"+strategy.String(), func(t *testing.T) {
				t.Parallel()

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				s := inmem.New()
				if err := s.Grants().Save(ctx, &store.Grant{ID: "grant-1", Subject: "sub", ClientID: "client"}); err != nil {
					t.Fatalf("Grants.Save: %v", err)
				}
				now, down := start, false
				issuedAt := start.Add(time.Second)
				grants := grantDeleteHook{s.Grants(), func() {
					now = issuedAt
					down = c.sweepDown
					if c.callerLeaves {
						cancel()
					}
				}, c.deleteErr}
				_, err := revocation.NewRevoker(
					refreshSweepFault{s.RefreshTokens(), &down}, s.OpaqueAccessTokens(), s.AccessTokens(),
					tombstones{s.GrantRevocations()}, strategy, time.Hour, start, "test",
				).RevokeGrant(ctx, grants, "grant-1", timex.ClockFunc(func() time.Time { return now }))

				switch {
				case c.wantErr == "" && err != nil:
					t.Errorf("RevokeGrant: %v", err)
				case c.wantErr != "" && (err == nil || !errors.Is(err, errGrantStoreDown) || !strings.Contains(err.Error(), c.wantErr)):
					t.Errorf("RevokeGrant error = %v, want %q", err, c.wantErr)
				}
				closed, err := revocation.GrantClosedToIssuance(context.Background(), s.GrantRevocations(), "grant-1", issuedAt)
				if err != nil {
					t.Fatalf("GrantClosedToIssuance: %v", err)
				}
				if !closed {
					t.Error("the grant is open for a code issued before its record was deleted")
				}
			})
		}
	}
}

// The outcome counts what either teardown revoked, and tells a record that was
// there from one that was not.
func TestRevokeGrant_ReportsBothTeardownsAndTheRecord(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		deleteErr error
		want      revocation.RecordFate
	}{
		"held":   {nil, revocation.RecordDeleted},
		"gone":   {store.ErrNotFound, revocation.RecordAbsent},
		"failed": {errGrantStoreDown, revocation.RecordDeleteFailed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			clock := timex.ClockFunc(func() time.Time { return now })
			s := inmem.New(inmem.WithClock(clock))
			issue := func(id string) {
				if err := errors.Join(
					s.OpaqueAccessTokens().Save(ctx, &store.OpaqueAccessToken{
						ID: id, GrantID: "grant-1", ClientID: "client", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
					}),
					s.AccessTokens().Register(ctx, store.AccessTokenRecord{
						JTI: id, GrantID: "grant-1", ClientID: "client", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
					}),
				); err != nil {
					t.Errorf("issue %s: %v", id, err)
				}
			}
			issue("before-1")
			issue("before-2")
			if err := s.Grants().Save(ctx, &store.Grant{ID: "grant-1", Subject: "sub", ClientID: "client"}); err != nil {
				t.Fatalf("Grants.Save: %v", err)
			}
			grants := grantDeleteHook{s.Grants(), func() { issue("meanwhile") }, c.deleteErr}
			out, err := revocation.NewRevoker(
				s.RefreshTokens(), s.OpaqueAccessTokens(), s.AccessTokens(), s.GrantRevocations(),
				store.RevocationStrategyJTIRegistry, time.Hour, now, "test",
			).RevokeGrant(ctx, grants, "grant-1", clock)
			if failed := c.want == revocation.RecordDeleteFailed; failed != (err != nil) {
				t.Errorf("RevokeGrant: %v", err)
			}
			if out.RegistryRevoked != 3 || out.OpaqueRevoked != 3 || out.Record != c.want {
				t.Errorf("outcome = %+v, want 3 rows in each store and record fate %d", out, c.want)
			}
		})
	}
}
