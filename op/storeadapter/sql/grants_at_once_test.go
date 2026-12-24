package oidcsql_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

const (
	grantsAtOnce = 16
	grantRounds  = 10
)

// amendGrant runs the transaction of a completed authorization: it reads the
// grant of subject, adds scope or creates the grant, and saves a code.
func amendGrant(ctx context.Context, s *oidcsql.Store, subject, scope string) error {
	tx, err := s.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := contract.Reference
	g, err := tx.Grants().FindBySubjectClient(ctx, subject, "client")
	switch {
	case errors.Is(err, store.ErrNotFound):
		g = &store.Grant{ID: "grant-" + subject + scope, Subject: subject, ClientID: "client", CreatedAt: now}
	case err != nil:
		return err
	}
	g.Scope = append(g.Scope, scope)
	g.UpdatedAt = now.Add(time.Duration(len(g.Scope)) * time.Second)
	if err := tx.Grants().Save(ctx, g); err != nil {
		return err
	}
	if err := tx.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
		ID: "code-" + subject + scope, ClientID: "client", Subject: subject, GrantID: g.ID, CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// runGrantsOfDifferentUsers completes the authorizations of many users at once,
// first without a grant and then with one, next to writes outside a transaction.
// No transaction waits for a user of its own, so none may be refused.
func runGrantsOfDifferentUsers(t *testing.T, s *oidcsql.Store) {
	t.Helper()
	ctx := t.Context()
	for _, scope := range []string{"first", "second"} {
		failed := make([]error, grantsAtOnce*grantRounds)
		for round := range grantRounds {
			var wg sync.WaitGroup
			for i := range grantsAtOnce {
				n := round*grantsAtOnce + i
				subject := fmt.Sprintf("user-%03d", n*37%len(failed)) // not in key order
				wg.Go(func() {
					if err := saveSession(ctx, s, subject+scope); err != nil {
						failed[n] = err
						return
					}
					failed[n] = amendGrant(ctx, s, subject, scope)
				})
			}
			wg.Wait()
		}
		bad := slices.DeleteFunc(failed, func(err error) bool { return err == nil })
		if len(bad) > 0 {
			t.Errorf("%s authorization: %d of %d failed, the first with: %v", scope, len(bad), grantsAtOnce*grantRounds, bad[0])
		}
	}
}

func saveSession(ctx context.Context, s *oidcsql.Store, id string) error {
	now := contract.Reference
	return s.Sessions().Save(ctx, &store.Session{ID: "session-" + id, Subject: id, AuthTime: now, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)})
}

func TestSQLite_GrantsOfDifferentUsersAtOnce(t *testing.T) {
	t.Parallel()
	runGrantsOfDifferentUsers(t, migratedStore(t, openSQLite(t), oidcsql.SQLite()))
}
