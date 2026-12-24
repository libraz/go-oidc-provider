package contract

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file races transactions against each other and against writers outside
// them. The cases in contract_concurrency.go race single calls, which a
// backend with a second, thinner implementation behind [store.Tx] passes
// while its transactions spend one credential twice.

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var transactionRaceCases = []subtest{
	{"AuthorizationCodeConsumeHasOneWinner", txRaceAuthCodeConsume},
	{"RefreshRotationHasOneWinner", txRaceRefreshRotation},
	{"PushedAuthRequestConsumeHasOneWinner", txRacePARConsume},
	{"AuthorizationCodeSaveHasOneWinner", txRaceAuthCodeSave},
	{"RefreshRotationRacingRevokeChainLeavesNoLiveDescendant", txRaceRotationRevokeChain},
	{"RefreshRotationRacingRevokeByGrantLeavesNoLiveDescendant", txRaceRotationRevokeByGrant},
	{"RefreshRotationRacingRevokeByClientLeavesNoLiveDescendant", txRaceRotationRevokeByClient},
	{"RefreshSaveRacingRevokeByGrantLeavesNoLiveDescendant", raceSaveRevokeByGrant},
	{"RefreshSaveRacingRevokeByClientLeavesNoLiveDescendant", raceSaveRevokeByClient},
	{"GrantAmendNeverRestoresADeletedGrant", txRaceGrantAmendDelete},
}

const (
	// pairRounds repeats a race on a fresh record.
	pairRounds = 5
	// pairOverlap holds a transaction open between its first write and its
	// commit, as a round trip would, so that the racers overlap.
	pairOverlap = 5 * time.Millisecond
)

// inRacedTx runs fn in one transaction and commits it, starting over on
// [store.ErrConflict] as the OP does.
func inRacedTx(ctx context.Context, txr store.Transactional, fn func(store.Tx) error) error {
	var err error
	for range grantAmendAttempts {
		if err = inRacedTxOnce(ctx, txr, fn); !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return err
}

func inRacedTxOnce(ctx context.Context, txr store.Transactional, fn func(store.Tx) error) error {
	tx, err := txr.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// assertLosersHear requires every losing attempt to report want.
func assertLosersHear(t *testing.T, op string, errs []error, want error) {
	t.Helper()
	for i, err := range errs {
		if err != nil && !errors.Is(err, want) {
			t.Fatalf("%s: losing attempt %d: want %v, got %v", op, i, want, err)
		}
	}
}

func txRaceAuthCodeConsume(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		id := "tx-race-code-" + strconv.Itoa(round)
		if err := b.Store.AuthorizationCodes().Save(ctx, newAuthCode(b.Now(), id)); err != nil {
			t.Fatalf("Save: %v", err)
		}
		errs := race(
			func() { _, _ = b.Store.AuthorizationCodes().Find(ctx, id+"-warmup") },
			everyRacer(func(int) error {
				return inRacedTx(ctx, txr, func(tx store.Tx) error {
					_, err := tx.AuthorizationCodes().Consume(ctx, id)
					time.Sleep(pairOverlap)
					return err
				})
			})...,
		)
		assertOneConsumeWinner(t, "Tx.AuthorizationCodes().Consume", errs)
	}
}

// txRaceRefreshRotation redeems one refresh token from several transactions,
// each saving its own successor, as the token endpoint does.
func txRaceRefreshRotation(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		root := newRefresh(b.Now(), "tx-race-rt-"+strconv.Itoa(round), nil)
		seedRefreshTokens(t, b.Store, ctx, root)
		successor := func(i int) string { return root.ID + "-child-" + strconv.Itoa(i) }
		errs := race(
			func() { _, _ = b.Store.RefreshTokens().Find(ctx, root.ID+"-warmup") },
			everyRacer(func(i int) error {
				return inRacedTx(ctx, txr, func(tx store.Tx) error {
					return rotateIn(ctx, tx, root, newRefresh(b.Now(), successor(i), &root.ID))
				})
			})...,
		)
		assertOneConsumeWinner(t, "a rotation in a transaction", errs)
		for i, err := range errs {
			if err == nil {
				assertRefreshLive(t, b.Store, successor(i))
			} else if _, err := b.Store.RefreshTokens().Find(ctx, successor(i)); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("Find the successor of losing rotation %d: want ErrNotFound, got %v", i, err)
			}
		}
	}
}

// rotateIn consumes root and saves child in tx.
func rotateIn(ctx context.Context, tx store.Tx, root, child *store.RefreshToken) error {
	if _, err := tx.RefreshTokens().Consume(ctx, root.ID); err != nil {
		return err
	}
	time.Sleep(pairOverlap)
	return tx.RefreshTokens().Save(ctx, child)
}

func txRacePARConsume(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		uri := "urn:ietf:params:oauth:request_uri:tx-race-" + strconv.Itoa(round)
		if err := b.Store.PushedAuthRequests().Save(ctx, newPAR(b.Now(), uri)); err != nil {
			t.Fatalf("Save: %v", err)
		}
		errs := race(
			func() { _, _ = b.Store.PushedAuthRequests().Find(ctx, uri+"-warmup") },
			everyRacer(func(i int) error {
				return inRacedTx(ctx, txr, func(tx store.Tx) error {
					if _, err := tx.PushedAuthRequests().Consume(ctx, uri); err != nil {
						return err
					}
					time.Sleep(pairOverlap)
					code := "tx-race-par-code-" + strconv.Itoa(round) + "-" + strconv.Itoa(i)
					return tx.AuthorizationCodes().Save(ctx, newAuthCode(b.Now(), code))
				})
			})...,
		)
		assertOneConsumeWinner(t, "Tx.PushedAuthRequests().Consume", errs)
	}
}

// txRaceAuthCodeSave saves one code ID from several transactions, as two
// completions of one interaction do.
func txRaceAuthCodeSave(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		id := "tx-race-save-" + strconv.Itoa(round)
		subject := func(i int) string { return "sub-" + strconv.Itoa(i) }
		errs := race(
			func() { _, _ = b.Store.AuthorizationCodes().Find(ctx, id+"-warmup") },
			everyRacer(func(i int) error {
				return inRacedTx(ctx, txr, func(tx store.Tx) error {
					code := newAuthCode(b.Now(), id)
					code.Subject = subject(i)
					err := tx.AuthorizationCodes().Save(ctx, code)
					time.Sleep(pairOverlap)
					return err
				})
			})...,
		)
		winner := assertOneWinner(t, "Tx.AuthorizationCodes().Save", errs)
		assertLosersHear(t, "Tx.AuthorizationCodes().Save", errs, store.ErrAlreadyExists)
		got, err := b.Store.AuthorizationCodes().Find(ctx, id)
		if err != nil {
			t.Fatalf("Find: %v", err)
		}
		if got.Subject != subject(winner) {
			t.Fatalf("stored code names %q, want the winner %q", got.Subject, subject(winner))
		}
	}
}

// revocation is one of the cascades that retire a refresh token.
type revocation func(ctx context.Context, tokens store.RefreshTokenStore, root *store.RefreshToken) error

func revokeChain(ctx context.Context, tokens store.RefreshTokenStore, root *store.RefreshToken) error {
	return tokens.RevokeChain(ctx, root.ID)
}

func revokeByGrant(ctx context.Context, tokens store.RefreshTokenStore, root *store.RefreshToken) error {
	return tokens.RevokeByGrant(ctx, root.GrantID)
}

// revokeByClient returns the cascade by client, skipping a backend without it.
func revokeByClient(t *testing.T, s store.Store) revocation {
	t.Helper()
	cascade := requireCapability[store.RevokeByClient](t, s.RefreshTokens())
	return func(ctx context.Context, _ store.RefreshTokenStore, root *store.RefreshToken) error {
		return cascade.RevokeByClient(ctx, root.ClientID)
	}
}

func txRaceRotationRevokeChain(t *testing.T, f Factory) {
	b := f(t)
	raceRotationAgainst(t, b, txRotation(t, b), revokeChain)
}

func txRaceRotationRevokeByGrant(t *testing.T, f Factory) {
	b := f(t)
	raceRotationAgainst(t, b, txRotation(t, b), revokeByGrant)
}

func txRaceRotationRevokeByClient(t *testing.T, f Factory) {
	b := f(t)
	raceRotationAgainst(t, b, txRotation(t, b), revokeByClient(t, b.Store))
}

func raceSaveRevokeByGrant(t *testing.T, f Factory) {
	b := f(t)
	raceRotationAgainst(t, b, plainRotation(b), revokeByGrant)
}

func raceSaveRevokeByClient(t *testing.T, f Factory) {
	b := f(t)
	raceRotationAgainst(t, b, plainRotation(b), revokeByClient(t, b.Store))
}

type rotation func(ctx context.Context, root, child *store.RefreshToken) error

func txRotation(t *testing.T, b Backend) rotation {
	t.Helper()
	txr := requireTransactional(t, b.Store)
	return func(ctx context.Context, root, child *store.RefreshToken) error {
		return inRacedTx(ctx, txr, func(tx store.Tx) error { return rotateIn(ctx, tx, root, child) })
	}
}

func plainRotation(b Backend) rotation {
	return func(ctx context.Context, _, child *store.RefreshToken) error {
		return b.Store.RefreshTokens().Save(ctx, child)
	}
}

// raceRotationAgainst rotates several refresh tokens while each is revoked.
// Whichever comes first, no successor may be left redeemable.
func raceRotationAgainst(t *testing.T, b Backend, rotate rotation, revoke revocation) {
	t.Helper()
	ctx := context.Background()
	tokens := b.Store.RefreshTokens()
	for round := range pairRounds {
		children := make([]string, concurrentRacers)
		attempts := make([]func() error, 0, 2*concurrentRacers)
		for i := range concurrentRacers {
			suffix := strconv.Itoa(round) + "-" + strconv.Itoa(i)
			root := newRefresh(b.Now(), "race-revoke-root-"+suffix, nil)
			root.GrantID, root.ClientID = "grant-"+suffix, "client-"+suffix
			seedRefreshTokens(t, b.Store, ctx, root)
			child := newRefresh(b.Now(), "race-revoke-child-"+suffix, &root.ID)
			child.GrantID, child.ClientID = root.GrantID, root.ClientID
			children[i] = child.ID
			attempts = append(attempts,
				func() error { return rotate(ctx, root, child) },
				func() error { return revoke(ctx, tokens, root) },
			)
		}
		errs := race(func() { _, _ = tokens.Find(ctx, "race-revoke-warmup") }, attempts...)
		for i, child := range children {
			rotateErr, revokeErr := errs[2*i], errs[2*i+1]
			if revokeErr != nil {
				t.Fatalf("revocation %d racing a rotation: %v", i, revokeErr)
			}
			if rotateErr != nil && !errors.Is(rotateErr, store.ErrAlreadyConsumed) && !errors.Is(rotateErr, store.ErrNotFound) {
				t.Fatalf("rotation %d racing a revocation: want nil, ErrAlreadyConsumed or ErrNotFound, got %v", i, rotateErr)
			}
			assertRevoked(t, b.Store, child)
		}
	}
}

// txRaceGrantAmendDelete revokes grants while transactions that read them add a
// scope: a consent the user withdrew must not come back.
func txRaceGrantAmendDelete(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	grants := b.Store.Grants()
	for round := range pairRounds {
		id := func(i int) string { return roundID("grant-amend-delete", round, i) }
		for i := range concurrentRacers {
			if err := grants.Save(ctx, newGrant(b.Now(), id(i), "sub-"+id(i), "client")); err != nil {
				t.Fatalf("Save: %v", err)
			}
		}
		raceWithDelete(t,
			func() { _, _ = grants.Find(ctx, "grant-amend-delete-warmup") },
			func(i int) error {
				return inRacedTx(ctx, txr, func(tx store.Tx) error {
					g, err := tx.Grants().Find(ctx, id(i))
					if err != nil {
						return err
					}
					time.Sleep(pairOverlap)
					g.Scope = append(g.Scope, "email")
					return tx.Grants().Save(ctx, g)
				})
			},
			func(i int) error { return grants.Delete(ctx, id(i)) },
			func(i int) error { _, err := grants.Find(ctx, id(i)); return err },
		)
	}
}
