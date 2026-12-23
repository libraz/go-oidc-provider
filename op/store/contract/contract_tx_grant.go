package contract

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// txGrantLookupsSeeStagedWrites pins read-your-own-writes on the grant
// lookups that are not keyed by id. A lookup served from a secondary index
// is the one a backend most easily answers from committed state alone.
func txGrantLookupsSeeStagedWrites(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	tx := beginTx(t, txr, ctx)
	grants := tx.Grants()

	if err := grants.Save(ctx, newGrant(b.Now(), "tx-staged-grant", "tx-sub", "tx-client")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := grants.FindBySubjectClient(ctx, "tx-sub", "tx-client")
	if err != nil {
		t.Fatalf("FindBySubjectClient of a staged grant: %v", err)
	}
	if got.ID != "tx-staged-grant" {
		t.Fatalf("FindBySubjectClient = %q, want the staged grant", got.ID)
	}
	listed, err := grants.ListBySubject(ctx, "tx-sub")
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListBySubject of a staged grant = %d grants, %v; want 1", len(listed), err)
	}

	if err := grants.Delete(ctx, "tx-staged-grant"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := grants.FindBySubjectClient(ctx, "tx-sub", "tx-client"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindBySubjectClient after a staged Delete: want ErrNotFound, got %v", err)
	}
}

// txGrantDeleteMissing pins that Delete inside a transaction reports an
// absent grant as it does outside one, a grant the same transaction
// already deleted included.
func txGrantDeleteMissing(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	if err := b.Store.Grants().Save(ctx, newGrant(b.Now(), "tx-del-grant", "sub", "client")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	tx := beginTx(t, txr, ctx)
	if err := tx.Grants().Delete(ctx, "tx-del-absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Delete of an absent grant: want ErrNotFound, got %v", err)
	}
	if err := tx.Grants().Delete(ctx, "tx-del-grant"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := tx.Grants().Delete(ctx, "tx-del-grant"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("repeat Delete: want ErrNotFound, got %v", err)
	}
}

// txEmptyKeysAfterCommit pins that a call an open handle answers without
// touching the backend, because its key is empty, still reports a settled
// one.
func txEmptyKeysAfterCommit(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	tx := beginTx(t, txr, ctx)
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	assertTxRequired(t, "RefreshTokens().RevokeByGrant", false, tx.RefreshTokens().RevokeByGrant(ctx, ""))
	if at := tx.AccessTokens(); at != nil {
		_, err := at.RevokeByGrant(ctx, "")
		assertTxRequired(t, "AccessTokens().RevokeByGrant", false, err)
	}
	if at := tx.OpaqueAccessTokens(); at != nil {
		_, err := at.RevokeByGrant(ctx, "")
		assertTxRequired(t, "OpaqueAccessTokens().RevokeByGrant", false, err)
		assertTxRequired(t, "OpaqueAccessTokens().RevokeByID", false, at.RevokeByID(ctx, ""))
		_, err = at.Find(ctx, "")
		assertTxRequired(t, "OpaqueAccessTokens().Find", false, err)
	}
	if gr := tx.GrantRevocations(); gr != nil {
		assertTxRequired(t, "GrantRevocations().RevokeGrant", false, gr.RevokeGrant(ctx, store.GrantTombstone{}))
		assertTxRequired(t, "GrantRevocations().RevokeJTI", false, gr.RevokeJTI(ctx, store.RevokedJTI{}))
		_, err := gr.IsRevoked(ctx, "", "", b.Now())
		assertTxRequired(t, "GrantRevocations().IsRevoked", false, err)
	}
}
