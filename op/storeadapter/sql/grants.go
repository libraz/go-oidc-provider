package oidcsql

import (
	"context"
	"crypto/sha256"
	databasesql "database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/libraz/go-oidc-provider/op/store"
)

type grantStore struct {
	parent *Store
	tx     *databasesql.Tx
	// absent is the last pair a lookup inside tx found no grant of, on MySQL.
	absent *grantPair
}

type grantPair struct{ subject, clientID string }

func newGrantStore(s *Store, tx *databasesql.Tx) *grantStore {
	return &grantStore{parent: s, tx: tx}
}

func (s *grantStore) runner() runner { return pickRunner(s.parent, s.tx) }

func (s *grantStore) Save(ctx context.Context, g *store.Grant) error {
	claims, err := encodeMapFor("grants.Save", "claims", g.Claims)
	if err != nil {
		return err
	}
	details, err := encodeObjectArrayFor("grants.Save", "authorization details", g.AuthorizationDetails)
	if err != nil {
		return err
	}
	_, err = s.runner().ExecContext(ctx, s.parent.queries.grantSave,
		g.ID, g.Subject, g.ClientID,
		encodeStrings(g.Scope), claims,
		timeToInt64(g.AuthTime), g.ACR, encodeStrings(g.AMR),
		details,
		timeToInt64(g.CreatedAt), timeToInt64(g.UpdatedAt))
	if err != nil {
		// A grant is amended rather than replaced, so the write that
		// lands here carries a basis the caller read earlier. The
		// engines that cannot hold that basis under a row lock refuse
		// the write instead, and [store.GrantStore.Save] names
		// [store.ErrConflict] as the answer that tells the caller to
		// re-read and re-apply. Anything else reaches the user as a
		// 500 on one engine while another engine's row lock made the
		// same pair of authorizations succeed.
		return wrapErr("grants.Save", asLockConflict(err))
	}
	if s.absent != nil && *s.absent == (grantPair{g.Subject, g.ClientID}) {
		return s.requireOnlyGrant(ctx, g)
	}
	return nil
}

func (s *grantStore) Find(ctx context.Context, id string) (*store.Grant, error) {
	query := s.parent.queries.grantFind
	if s.tx != nil {
		query = s.parent.queries.grantFindForUpdate
	}
	rec, err := s.scan(s.runner().QueryRowContext(ctx, query, id))
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, wrapErr("grants.Find", err)
	}
	return rec, nil
}

// FindBySubjectClient locks the grant it finds inside a transaction. When there
// is none, no row can be locked, yet two first authorizations of one user must
// not leave a grant each. SQLite runs one transaction at a time; the other two
// engines need a step of their own.
func (s *grantStore) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	if s.tx == nil {
		return s.findPair(ctx, s.parent.queries.grantFindBySubjectClient, subject, clientID)
	}
	pair := grantPair{subject, clientID}
	switch s.parent.dialect.name {
	case "mysql":
		return s.findPairMySQL(ctx, pair)
	case "postgres":
		return s.findPairPostgres(ctx, pair)
	default:
		return s.findPair(ctx, s.parent.queries.grantFindBySubjectClient, subject, clientID)
	}
}

func (s *grantStore) findPair(ctx context.Context, query, subject, clientID string) (*store.Grant, error) {
	rec, err := s.scan(s.runner().QueryRowContext(ctx, query, subject, clientID))
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, wrapErr("grants.FindBySubjectClient", err)
	}
	return rec, nil
}

// findPairPostgres takes a lock named after the pair when there is no grant,
// and looks again: the transaction that held it may have created one.
func (s *grantStore) findPairPostgres(ctx context.Context, pair grantPair) (*store.Grant, error) {
	query := s.parent.queries.grantFindBySubjectClientForUpdate
	rec, err := s.findPair(ctx, query, pair.subject, pair.clientID)
	if !errors.Is(err, store.ErrNotFound) {
		return rec, err
	}
	key := pair.lockKey(s.parent.queries.grantFind)
	if _, err := s.runner().ExecContext(ctx, s.parent.queries.grantPairLock, key); err != nil {
		return nil, wrapErr("grants.FindBySubjectClient.lock", err)
	}
	return s.findPair(ctx, query, pair.subject, pair.clientID)
}

// lockKey derives the advisory lock of the pair. scope tells two sets of tables
// in one database apart.
func (p grantPair) lockKey(scope string) int64 {
	sum := sha256.Sum256([]byte(strings.Join([]string{scope, p.subject, p.clientID}, "\x00")))
	return int64(binary.BigEndian.Uint64(sum[:8])) //nolint:gosec // any 64 bits serve as the key.
}

// findPairMySQL looks without a lock and then locks the grant by its key. A
// locking look by the pair would lock the gap around it, and the first
// authorizations of two users in one gap deadlock on their inserts. Without a
// grant, Save makes sure that it creates the only one.
func (s *grantStore) findPairMySQL(ctx context.Context, pair grantPair) (*store.Grant, error) {
	var id string
	err := s.runner().QueryRowContext(ctx, s.parent.queries.grantIDBySubjectClient, pair.subject, pair.clientID).Scan(&id)
	if err != nil && !errors.Is(err, databasesql.ErrNoRows) {
		return nil, wrapErr("grants.FindBySubjectClient", err)
	}
	if err == nil {
		rec, err := s.Find(ctx, id)
		if !errors.Is(err, store.ErrNotFound) {
			return rec, err
		}
	}
	s.absent = &pair
	return nil, store.ErrNotFound
}

// requireOnlyGrant reports [store.ErrConflict] when g, just created because its
// pair had no grant, is not the only one. The look waits for a grant another
// transaction is creating. Both sides write before they look, so one of them
// sees the other.
func (s *grantStore) requireOnlyGrant(ctx context.Context, g *store.Grant) error {
	const op = "grants.Save.only"
	rows, err := s.runner().QueryContext(ctx, s.parent.queries.grantIDsBySubjectClientForUpdate, g.Subject, g.ClientID)
	if err != nil {
		return wrapErr(op, asLockConflict(err))
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return wrapErr(op, err)
		}
		if id != g.ID {
			return fmt.Errorf("oidcsql: %s: the user and the client have a grant by now: %w", op, store.ErrConflict)
		}
	}
	return wrapErr(op, asLockConflict(rows.Err()))
}

func (s *grantStore) ListBySubject(ctx context.Context, subject string) ([]*store.Grant, error) {
	rows, err := s.runner().QueryContext(ctx, s.parent.queries.grantListBySubject, subject)
	if err != nil {
		return nil, wrapErr("grants.ListBySubject", err)
	}
	defer rows.Close() //nolint:errcheck // best-effort close; the explicit error path inside the loop already handles failure.
	var out []*store.Grant
	for rows.Next() {
		rec, err := s.scan(rows)
		if err != nil {
			return nil, wrapErr("grants.ListBySubject.scan", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapErr("grants.ListBySubject.iter", err)
	}
	return out, nil
}

func (s *grantStore) ListClientIDsBySubject(
	ctx context.Context,
	subject, cursor string,
	limit int,
) (store.GrantClientPage, error) {
	if limit <= 0 {
		return store.GrantClientPage{}, errors.New("oidcsql: grant client page limit must be positive")
	}
	ids, next, err := scanKeysetPage(ctx, s.runner(), "grants.ListClientIDsBySubject",
		s.parent.queries.grantListClientIDs, subject, cursor, limit)
	if err != nil {
		return store.GrantClientPage{}, err
	}
	return store.GrantClientPage{ClientIDs: ids, NextCursor: next}, nil
}

// ListSubjectsByClient returns a bounded, distinct keyset page for the
// client-scoped grant view used by registration deletion fan-out. The
// limit+1 fetch lets callers detect another page without materialising every
// grant row or subject in the database.
func (s *grantStore) ListSubjectsByClient(
	ctx context.Context,
	clientID, cursor string,
	limit int,
) (store.GrantSubjectPage, error) {
	if limit <= 0 {
		return store.GrantSubjectPage{}, errors.New("oidcsql: grant subject page limit must be positive")
	}
	subjects, next, err := scanKeysetPage(ctx, s.runner(), "grants.ListSubjectsByClient",
		s.parent.queries.grantListSubjects, clientID, cursor, limit)
	if err != nil {
		return store.GrantSubjectPage{}, err
	}
	return store.GrantSubjectPage{Subjects: subjects, NextCursor: next}, nil
}

// scanKeysetPage runs a keyset query taking (scope, cursor, limit+1) and
// scanning one string key per row. The extra row lets it report whether
// another page follows: next is the last key of the returned page, or
// empty on the final one.
func scanKeysetPage(
	ctx context.Context,
	r runner,
	op, query, scope, cursor string,
	limit int,
) (keys []string, next string, err error) {
	rows, err := r.QueryContext(ctx, query, scope, cursor, limit+1)
	if err != nil {
		return nil, "", wrapErr(op, err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err below reports iteration failures.
	keys = make([]string, 0, limit+1)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, "", wrapErr(op+".scan", err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, "", wrapErr(op+".iter", err)
	}
	if len(keys) > limit {
		keys = keys[:limit]
		next = keys[len(keys)-1]
	}
	return keys, next, nil
}

func (s *grantStore) HasAny(ctx context.Context) (bool, error) {
	var probe int
	err := s.runner().QueryRowContext(ctx, s.parent.queries.grantHasAny).Scan(&probe)
	if errors.Is(err, databasesql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, wrapErr("grants.HasAny", err)
	}
	return true, nil
}

func (s *grantStore) Delete(ctx context.Context, id string) error {
	return execDeleteOne(ctx, s.runner(), "grants.Delete", s.parent.queries.grantDelete, id)
}

// RevokeByClient implements [store.RevokeByClient]. The dynamic
// registration cascade invokes it after a successful
// DELETE /register/{client_id} so the deleted client's grants are
// removed in one shot. A missing client is not an error.
func (s *grantStore) RevokeByClient(ctx context.Context, clientID string) error {
	if clientID == "" {
		return requireOpen(ctx, s.tx)
	}
	if _, err := s.runner().ExecContext(ctx, s.parent.queries.grantDeleteByClient, clientID); err != nil {
		return wrapErr("grants.RevokeByClient", err)
	}
	return nil
}

// scanner abstracts *sql.Row and *sql.Rows so [grantStore.scan] can
// drive both single-row Find and multi-row List paths through one
// helper.
type scanner interface {
	Scan(dest ...any) error
}

func (s *grantStore) scan(sc scanner) (*store.Grant, error) {
	var (
		g          store.Grant
		scopeRaw   []byte
		claimsRaw  []byte
		amrRaw     []byte
		detailsRaw []byte
		authTime   int64
		created    int64
		updated    int64
	)
	if err := sc.Scan(
		&g.ID, &g.Subject, &g.ClientID,
		&scopeRaw, &claimsRaw, &authTime,
		&g.ACR, &amrRaw, &detailsRaw,
		&created, &updated,
	); err != nil {
		return nil, err
	}
	scope, err := decodeStrings(scopeRaw)
	if err != nil {
		return nil, err
	}
	claims, err := decodeMap(claimsRaw)
	if err != nil {
		return nil, err
	}
	amr, err := decodeStrings(amrRaw)
	if err != nil {
		return nil, err
	}
	details, err := decodeObjectArray(detailsRaw)
	if err != nil {
		return nil, err
	}
	g.Scope = scope
	g.Claims = claims
	g.AMR = amr
	g.AuthorizationDetails = details
	g.AuthTime = int64ToTime(authTime)
	g.CreatedAt = int64ToTime(created)
	g.UpdatedAt = int64ToTime(updated)
	return &g, nil
}
