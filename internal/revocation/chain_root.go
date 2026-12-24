package revocation

import (
	"context"
	"errors"

	"github.com/libraz/go-oidc-provider/op/store"
)

// FindRoot follows RefreshToken.ParentID pointers from startID towards the
// chain root and returns the chain handle a revocation cascade should start
// from.
//
// The first hop resolves startID as a bearer credential through the hash-only
// [store.RefreshTokenStore.Find]. Every later hop presents a stored parent
// handle (which a hash-on-store backend returns as a one-way digest) and is
// resolved through [store.RefreshChainResolver] when the backend implements it,
// falling back to Find for backends that return raw parent pointers. This keeps
// the public Find/Consume credential path hash-only — a leaked digest is never
// redeemable — while the chain walk still follows the hashed pointers.
//
// # An unresolvable ancestor is not a failed walk
//
// The walk stops at the deepest node it can resolve rather than giving up when
// an ancestor cannot be fetched, whatever the reason: the record is gone, the
// backend timed out, or it answered with a contract-violating nil. Rotation
// records are reclaimed oldest-first — by a scheduled sweep, or by a backend
// TTL, or by an operator's own retention — so the records that go missing are
// always a prefix of the chain, and every token that is still redeemable hangs
// below the boundary the walk stopped at. Revoking from there retires exactly
// the tokens a replay could still spend.
//
// Treating the gap as a failed walk would be strictly worse than useless:
// [store.RefreshTokenStore.RevokeChain] would never be called, so a chain whose
// oldest record had aged out would keep every live descendant alive after a
// replay was detected on it — and it is the long-lived chains, the ones an
// attacker has had the most time to work with, that lose their oldest records
// first. A transport fault deserves the same treatment for a sharper reason:
// the cascade is armed once, at the moment a replay is detected, and is never
// retried, so a momentary store timeout on an ancestor lookup would drop the
// revocation permanently.
//
// Two failures stay hard, because neither has a safe node to fall back to:
// startID itself not resolving (there is nothing to cascade from), and a record
// naming a different client than the one the walk began with (the pointer graph
// is not trustworthy, and following it further could retire another client's
// tokens). Exhausting limit also fails: a chain that long is a loop or a
// corrupted graph, not a rotation history.
//
// The returned error is the store fault that stopped the walk, and never a
// plain [store.ErrNotFound]: a caller needs to tell "the record does not
// exist" (an ordinary miss) from "the store could not answer" (a fault worth
// surfacing). It comes with ok when an ancestor could not be read and the walk
// answers its deepest node, and without ok when startID itself could not.
// Every other failure (client mismatch, limit exhausted, a malformed call)
// returns a nil error.
func FindRoot(ctx context.Context, tokens store.RefreshTokenStore, startID string, limit int) (string, bool, error) {
	_, rootID, ok, err := walkToRoot(ctx, tokens, startID, limit)
	return rootID, ok, err
}

// walkToRoot is [FindRoot], and also returns the record of startID it read,
// nil when that did not resolve.
func walkToRoot(ctx context.Context, tokens store.RefreshTokenStore, startID string, limit int) (start *store.RefreshToken, rootID string, ok bool, err error) {
	if tokens == nil || startID == "" || limit <= 0 {
		return nil, "", false, nil
	}
	current := startID
	var deepest string
	for i := range limit {
		rec, err := findNode(ctx, tokens, current, i == 0)
		if err != nil {
			rootID, ok, err = findRootErrorOutcome(err, deepest)
			return start, rootID, ok, err
		}
		if start == nil {
			start = rec
		} else if rec.ClientID != start.ClientID {
			return start, "", false, nil
		}
		if rec.ParentID == nil {
			return start, current, true, nil
		}
		deepest = current
		current = *rec.ParentID
	}
	return start, "", false, nil
}

// findRootErrorOutcome classifies a lookup failure encountered while
// walking a chain in [FindRoot]: deepest is only ever set once a hop
// has been resolved, so a non-empty value means the failure is on an
// ancestor and the walk has a node worth cascading from. See FindRoot's
// "An unresolvable ancestor is not a failed walk" section for the
// policy this encodes. Extracted so FindRoot's loop body stays under
// the linter's cognitive-complexity budget.
func findRootErrorOutcome(err error, deepest string) (string, bool, error) {
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	return deepest, deepest != "", err
}

// FindByHandle resolves a record by a chain handle — a value previously
// returned as a [store.RefreshToken.ParentID] or as a [FindRoot] result —
// without treating it as a bearer credential. Backends that hash IDs on store
// implement [store.RefreshChainResolver] so the stored digest resolves
// directly; others round-trip their raw pointer through Find.
func FindByHandle(ctx context.Context, tokens store.RefreshTokenStore, handle string) (*store.RefreshToken, error) {
	return findNode(ctx, tokens, handle, false)
}

// findNode resolves a chain node. When credential is true the value is a bearer
// secret and goes through the hash-only Find; otherwise it is a stored chain
// handle resolved through [store.RefreshChainResolver] when available.
//
// A backend that answers with a nil record and a nil error violates the store
// contract; findNode normalises that pair onto [store.ErrNotFound] so the walk
// stops instead of dereferencing the missing record.
func findNode(ctx context.Context, tokens store.RefreshTokenStore, id string, credential bool) (*store.RefreshToken, error) {
	rec, err := resolveNode(ctx, tokens, id, credential)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, store.ErrNotFound
	}
	return rec, nil
}

func resolveNode(ctx context.Context, tokens store.RefreshTokenStore, id string, credential bool) (*store.RefreshToken, error) {
	if !credential {
		if r, ok := tokens.(store.RefreshChainResolver); ok {
			return r.FindByStoredHandle(ctx, id)
		}
	}
	return tokens.Find(ctx, id)
}
