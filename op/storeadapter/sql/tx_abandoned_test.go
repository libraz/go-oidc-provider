package oidcsql_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestSQLite_CommitOfAbandonedTransaction(t *testing.T) {
	t.Parallel()
	runCommitOfAbandonedTransaction(t, newSQLiteFactory(t))
}

// runCommitOfAbandonedTransaction pins that a Commit after the caller's
// context ended names the end of that context, so a request its client gave
// up on is told apart from a failure of the database.
func runCommitOfAbandonedTransaction(t *testing.T, f contract.Factory) {
	t.Helper()
	s, ok := f(t).Store.(*oidcsql.Store)
	if !ok {
		t.Fatal("the factory did not produce an *oidcsql.Store")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tx, err := s.BeginTx(ctx)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.Grants().Save(ctx, &store.Grant{ID: "abandoned", Subject: "s", ClientID: "c"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	cancel()
	// database/sql rolls the transaction back in the background; the handle
	// refuses a statement on a live context once it has.
	live, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	for {
		_, err := tx.Grants().Find(live, "abandoned")
		if errors.Is(err, store.ErrTxRequired) {
			break
		}
		if live.Err() != nil {
			t.Fatalf("the transaction was never rolled back: %v", err)
		}
	}
	if err := tx.Commit(); !errors.Is(err, context.Canceled) {
		t.Errorf("Commit = %v, want context.Canceled", err)
	}
	if err := tx.Commit(); !errors.Is(err, store.ErrTxRequired) {
		t.Errorf("second Commit = %v, want ErrTxRequired", err)
	}
	if _, err := s.Grants().Find(t.Context(), "abandoned"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Find after the abandoned transaction = %v, want ErrNotFound", err)
	}
}
