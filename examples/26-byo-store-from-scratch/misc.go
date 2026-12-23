//go:build example

// misc.go — the small substores outside the transactional cluster:
// store.InteractionStore (vault_flow_scratch), store.ConsumedJTIStore
// (vault_seen_tickets), store.MetadataStore (vault_op_notes) and
// store.AuthnLockoutStore (vault_signin_strikes).

package main

import (
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// --- interactions --------------------------------------------------------

type interactionStore struct {
	q   querier
	now func() time.Time
}

var _ store.InteractionStoreCAS = (*interactionStore)(nil)

const (
	interactionUpsert = `
INSERT INTO vault_flow_scratch
  (scratch_id, relying_party, flow_step, driver_blob, expires_epoch, issued_epoch, touched_epoch)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(scratch_id) DO UPDATE SET
  relying_party = excluded.relying_party,
  flow_step     = excluded.flow_step,
  driver_blob   = excluded.driver_blob,
  expires_epoch = excluded.expires_epoch,
  issued_epoch  = excluded.issued_epoch,
  touched_epoch = excluded.touched_epoch`

	interactionSelect = `
SELECT scratch_id, relying_party, flow_step, driver_blob, expires_epoch, issued_epoch, touched_epoch
FROM vault_flow_scratch WHERE scratch_id = ?`

	interactionCompareAndSwap = `
UPDATE vault_flow_scratch
SET relying_party = ?, flow_step = ?, driver_blob = ?,
    expires_epoch = ?, issued_epoch = ?, touched_epoch = ?
WHERE scratch_id = ? AND driver_blob = ?
  AND (expires_epoch = 0 OR expires_epoch > ?)`

	interactionDeleteIfUnchanged = `
DELETE FROM vault_flow_scratch
WHERE scratch_id = ? AND driver_blob = ?
  AND (expires_epoch = 0 OR expires_epoch > ?)`

	interactionDelete = `DELETE FROM vault_flow_scratch WHERE scratch_id = ?`
)

// blobOf stores an absent driver state as an empty blob. NULL would break
// the column's constraint and never compare equal in a swap.
func blobOf(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func (s *interactionStore) Save(ctx context.Context, i *store.Interaction) error {
	_, err := s.q.ExecContext(ctx, interactionUpsert,
		i.ID, i.ClientID, i.Step, blobOf(i.RawState),
		epochOf(i.ExpiresAt), epochOf(i.CreatedAt), epochOf(i.UpdatedAt))
	if err != nil {
		return fmt.Errorf("interactions.Save: %w", err)
	}
	return nil
}

func (s *interactionStore) Find(ctx context.Context, id string) (*store.Interaction, error) {
	var (
		i       store.Interaction
		raw     []byte
		expires int64
		created int64
		touched int64
	)
	err := s.q.QueryRowContext(ctx, interactionSelect, id).Scan(
		&i.ID, &i.ClientID, &i.Step, &raw, &expires, &created, &touched,
	)
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("interactions.Find: %w", err)
	}
	i.RawState = append([]byte(nil), raw...)
	i.ExpiresAt = timeOf(expires)
	i.CreatedAt = timeOf(created)
	i.UpdatedAt = timeOf(touched)
	if expired(i.ExpiresAt, s.now()) {
		return nil, store.ErrNotFound
	}
	return &i, nil
}

func (s *interactionStore) CompareAndSwap(
	ctx context.Context,
	previous,
	next *store.Interaction,
) error {
	if previous == nil || next == nil || previous.ID == "" || previous.ID != next.ID {
		return errors.New("interactions.CompareAndSwap: invalid snapshots")
	}
	res, err := s.q.ExecContext(
		ctx,
		interactionCompareAndSwap,
		next.ClientID,
		next.Step,
		blobOf(next.RawState),
		epochOf(next.ExpiresAt),
		epochOf(next.CreatedAt),
		epochOf(next.UpdatedAt),
		previous.ID,
		blobOf(previous.RawState),
		epochOf(s.now()),
	)
	if err != nil {
		return fmt.Errorf("interactions.CompareAndSwap: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("interactions.CompareAndSwap.RowsAffected: %w", err)
	}
	if n > 0 {
		return nil
	}
	if _, err := s.Find(ctx, previous.ID); errors.Is(err, store.ErrNotFound) {
		return store.ErrNotFound
	} else if err != nil {
		return err
	}
	return store.ErrConflict
}

func (s *interactionStore) DeleteIfUnchanged(
	ctx context.Context,
	previous *store.Interaction,
) error {
	if previous == nil || previous.ID == "" {
		return errors.New("interactions.DeleteIfUnchanged: invalid snapshot")
	}
	res, err := s.q.ExecContext(
		ctx,
		interactionDeleteIfUnchanged,
		previous.ID,
		blobOf(previous.RawState),
		epochOf(s.now()),
	)
	if err != nil {
		return fmt.Errorf("interactions.DeleteIfUnchanged: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("interactions.DeleteIfUnchanged.RowsAffected: %w", err)
	}
	if n > 0 {
		return nil
	}
	if _, err := s.Find(ctx, previous.ID); errors.Is(err, store.ErrNotFound) {
		return store.ErrNotFound
	} else if err != nil {
		return err
	}
	return store.ErrConflict
}

// Delete removes the scratch row and reports whether what it removed was
// live. The DELETE statement alone cannot tell a live row from an expired
// one still awaiting collection, so the read comes first: an expired
// interaction is absent on every path, and the row is reclaimed regardless.
func (s *interactionStore) Delete(ctx context.Context, id string) error {
	_, findErr := s.Find(ctx, id)
	absent := errors.Is(findErr, store.ErrNotFound)
	if findErr != nil && !absent {
		return findErr
	}
	res, err := s.q.ExecContext(ctx, interactionDelete, id)
	if err != nil {
		return fmt.Errorf("interactions.Delete: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("interactions.Delete.RowsAffected: %w", err)
	}
	if n == 0 || absent {
		return store.ErrNotFound
	}
	return nil
}

// --- consumed JTIs -------------------------------------------------------

type jtiStore struct {
	q   querier
	now func() time.Time
}

const (
	jtiInsert = `
INSERT INTO vault_seen_tickets (ticket_digest, expires_epoch) VALUES (?, ?)
ON CONFLICT(ticket_digest) DO UPDATE SET expires_epoch = excluded.expires_epoch
WHERE vault_seen_tickets.expires_epoch <> 0 AND vault_seen_tickets.expires_epoch <= ?`
	jtiSelect = `SELECT expires_epoch FROM vault_seen_tickets WHERE ticket_digest = ?`
)

// Mark records jti as consumed. The raw jti is hashed before storage so
// driver logs / replicas only ever see the digest, and a duplicate Mark
// surfaces as ErrAlreadyConsumed.
func (s *jtiStore) Mark(ctx context.Context, jti string, expiresAt time.Time) error {
	res, err := s.q.ExecContext(ctx, jtiInsert, digest(jti), epochOf(expiresAt), s.now().Unix())
	if err != nil {
		return fmt.Errorf("jtis.Mark: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("jtis.Mark.RowsAffected: %w", err)
	}
	if n == 0 {
		return store.ErrAlreadyConsumed
	}
	return nil
}

func (s *jtiStore) Has(ctx context.Context, jti string) (bool, error) {
	var exp int64
	err := s.q.QueryRowContext(ctx, jtiSelect, digest(jti)).Scan(&exp)
	if errors.Is(err, databasesql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("jtis.Has: %w", err)
	}
	if exp != 0 && !s.now().Before(time.Unix(exp, 0)) {
		// Treat expired entries as absent; the contract permits this.
		return false, nil
	}
	return true, nil
}

// --- metadata ------------------------------------------------------------

type metadataStore struct{ q querier }

const (
	metadataGet = `SELECT note_value FROM vault_op_notes WHERE note_key = ?`
	metadataSet = `
INSERT INTO vault_op_notes (note_key, note_value) VALUES (?, ?)
ON CONFLICT(note_key) DO UPDATE SET note_value = excluded.note_value`
)

func (s *metadataStore) Get(ctx context.Context, key string) (string, error) {
	var value string
	err := s.q.QueryRowContext(ctx, metadataGet, key).Scan(&value)
	if errors.Is(err, databasesql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("metadata.Get: %w", err)
	}
	return value, nil
}

func (s *metadataStore) Set(ctx context.Context, key, value string) error {
	if _, err := s.q.ExecContext(ctx, metadataSet, key, value); err != nil {
		return fmt.Errorf("metadata.Set: %w", err)
	}
	return nil
}

// --- authn lockouts ------------------------------------------------------

type lockoutStore struct{ q querier }

// AuthnLockoutDeleter is the extension Provider.ForgetSubject needs to
// erase a subject's lockout row.
var (
	_ store.AuthnLockoutStore   = (*lockoutStore)(nil)
	_ store.AuthnLockoutDeleter = (*lockoutStore)(nil)
)

const (
	lockoutDelete = `DELETE FROM vault_signin_strikes WHERE principal = ?`

	lockoutSelect = `
SELECT principal, strike_count, first_strike_epoch, barred_until_epoch, row_version
FROM vault_signin_strikes WHERE principal = ?`

	lockoutInsert = `
INSERT INTO vault_signin_strikes
  (principal, strike_count, first_strike_epoch, barred_until_epoch, row_version)
VALUES (?, ?, ?, ?, 1)
ON CONFLICT(principal) DO NOTHING`

	lockoutCompareAndSwap = `
UPDATE vault_signin_strikes
SET strike_count = ?, first_strike_epoch = ?, barred_until_epoch = ?, row_version = row_version + 1
WHERE principal = ? AND row_version = ?`
)

func (s *lockoutStore) Get(ctx context.Context, subject string) (*store.AuthnLockoutRecord, error) {
	var (
		r       store.AuthnLockoutRecord
		first   int64
		barred  int64
		version int64
	)
	err := s.q.QueryRowContext(ctx, lockoutSelect, subject).Scan(&r.Subject, &r.FailedCount, &first, &barred, &version)
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lockouts.Get: %w", err)
	}
	r.FirstFailureAt = timeOf(first)
	r.LockedUntil = timeOf(barred)
	r.Version = uint64(version)
	return &r, nil
}

// Delete removes the subject's strike row; an absent row is ErrNotFound.
func (s *lockoutStore) Delete(ctx context.Context, subject string) error {
	res, err := s.q.ExecContext(ctx, lockoutDelete, subject)
	if err != nil {
		return fmt.Errorf("lockouts.Delete: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("lockouts.Delete.RowsAffected: %w", err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// CompareAndSwap inserts when expectedVersion is zero and otherwise updates
// only the row still at expectedVersion; the database bumps the version.
func (s *lockoutStore) CompareAndSwap(ctx context.Context, expectedVersion uint64, next *store.AuthnLockoutRecord) (bool, error) {
	if next == nil || next.Subject == "" {
		return false, errors.New("lockouts.CompareAndSwap: nil record or empty subject")
	}
	if expectedVersion >= math.MaxInt64 {
		return false, errors.New("lockouts.CompareAndSwap: version overflow")
	}
	var (
		res databasesql.Result
		err error
	)
	if expectedVersion == 0 {
		res, err = s.q.ExecContext(ctx, lockoutInsert,
			next.Subject, next.FailedCount, epochOf(next.FirstFailureAt), epochOf(next.LockedUntil))
	} else {
		res, err = s.q.ExecContext(ctx, lockoutCompareAndSwap,
			next.FailedCount, epochOf(next.FirstFailureAt), epochOf(next.LockedUntil),
			next.Subject, int64(expectedVersion))
	}
	if err != nil {
		return false, fmt.Errorf("lockouts.CompareAndSwap: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("lockouts.CompareAndSwap: %w", err)
	}
	return n == 1, nil
}
