package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

type sessionStore struct {
	parent *Store
	tx     *databasesql.Tx
}

func newSessionStore(s *Store, tx *databasesql.Tx) *sessionStore {
	return &sessionStore{parent: s, tx: tx}
}

func (s *sessionStore) runner() runner { return pickRunner(s.parent, s.tx) }

func (s *sessionStore) Save(ctx context.Context, sess *store.Session) error {
	if sess == nil {
		return errors.New("oidcsql: nil session")
	}
	if sess.ExpiresAt.IsZero() {
		return errors.New("oidcsql: session requires ExpiresAt")
	}
	_, err := s.runner().ExecContext(ctx, s.parent.queries.sessionSave,
		sess.ID, sess.Subject,
		timeToInt64(sess.AuthTime), encodeStrings(sess.AMR),
		sess.ACR, sess.ChooserGroupID,
		timeToInt64(sess.ExpiresAt), timeToInt64(sess.CreatedAt), timeToInt64(sess.UpdatedAt))
	if err != nil {
		return wrapErr("sessions.Save", err)
	}
	return nil
}

func (s *sessionStore) Find(ctx context.Context, id string) (*store.Session, error) {
	rec, err := s.find(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err != nil {
		return nil, wrapErr("sessions.Find", err)
	}
	if isExpired(rec.ExpiresAt, s.parent.clock) {
		return nil, store.ErrNotFound
	}
	return rec, nil
}

func (s *sessionStore) Touch(ctx context.Context, id string, expiresAt, updatedAt time.Time) error {
	if expiresAt.IsZero() {
		return errors.New("oidcsql: session requires ExpiresAt")
	}
	// Validate the row exists and is not expired before applying
	// the update so the contract returns ErrNotFound for an absent
	// or expired session even when the UPDATE itself would have
	// succeeded.
	cur, err := s.find(ctx, id)
	if err != nil {
		return err
	}
	if isExpired(cur.ExpiresAt, s.parent.clock) {
		return store.ErrNotFound
	}
	n, err := execCount(ctx, s.runner(), "sessions.Touch", s.parent.queries.sessionTouch,
		timeToInt64(expiresAt), timeToInt64(updatedAt), id)
	if err != nil {
		return err
	}
	if n == 0 {
		// MySQL counts changed rows rather than matched ones, so a Touch
		// that writes the expiry the row already carries reports zero.
		// An OP whose clock has second granularity computes the same
		// value for two requests inside one second, and reporting the
		// second one as ErrNotFound signs the user out of a session the
		// read above just proved alive. Only a row that is really gone
		// may be reported absent, so decide on presence.
		return s.exists(ctx, id)
	}
	return nil
}

// exists returns nil when a session row carries id and
// [store.ErrNotFound] when none does. It disambiguates the
// zero-affected-rows outcome of [sessionStore.Touch], which is reached
// both by a no-op update and by an update against a row a concurrent
// Delete removed between the read and the write.
func (s *sessionStore) exists(ctx context.Context, id string) error {
	if _, err := s.find(ctx, id); err != nil {
		return err
	}
	return nil
}

// Delete removes the row and reports whether what it removed was live.
// The DELETE statement alone cannot tell a live row from an expired one
// still awaiting collection, so the read comes first: an expired
// session is absent on every path, and the row is reclaimed regardless.
func (s *sessionStore) Delete(ctx context.Context, id string) error {
	return deleteLive(ctx, s.runner(), "sessions.Delete", s.parent.queries.sessionDelete, id, func() error {
		_, err := s.Find(ctx, id)
		return err
	})
}

var _ store.SessionSubjectDeleter = (*sessionStore)(nil)

// DeleteBySubject implements [store.SessionSubjectDeleter]. It removes every
// row of the subject, expired ones included, and reports nil when none exist.
func (s *sessionStore) DeleteBySubject(ctx context.Context, subject string) error {
	if subject == "" {
		return errors.New("oidcsql: sessions.DeleteBySubject: empty subject")
	}
	_, err := execCount(ctx, s.runner(), "sessions.DeleteBySubject", s.parent.queries.sessionDeleteBySubject, subject)
	return err
}

func (s *sessionStore) ListByChooserGroup(ctx context.Context, groupID string) ([]*store.Session, error) {
	rows, err := s.runner().QueryContext(ctx, s.parent.queries.sessionListByChooserGroup, groupID)
	if err != nil {
		return nil, wrapErr("sessions.ListByChooserGroup", err)
	}
	defer rows.Close() //nolint:errcheck // best-effort close; the explicit error path inside the loop already handles failure.
	var out []*store.Session
	for rows.Next() {
		rec, err := s.scan(rows)
		if err != nil {
			return nil, wrapErr("sessions.ListByChooserGroup.scan", err)
		}
		if isExpired(rec.ExpiresAt, s.parent.clock) {
			continue
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapErr("sessions.ListByChooserGroup.iter", err)
	}
	return out, nil
}

// find is the no-expiry-filter lookup shared by Find and Touch.
func (s *sessionStore) find(ctx context.Context, id string) (*store.Session, error) {
	rec, err := s.scan(s.runner().QueryRowContext(ctx, s.parent.queries.sessionFind, id))
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *sessionStore) scan(sc scanner) (*store.Session, error) {
	var (
		sess     store.Session
		amrRaw   []byte
		authTime int64
		expires  int64
		created  int64
		updated  int64
	)
	if err := sc.Scan(
		&sess.ID, &sess.Subject,
		&authTime, &amrRaw, &sess.ACR, &sess.ChooserGroupID,
		&expires, &created, &updated,
	); err != nil {
		return nil, err
	}
	amr, err := decodeStrings(amrRaw)
	if err != nil {
		return nil, err
	}
	sess.AMR = amr
	sess.AuthTime = int64ToTime(authTime)
	sess.ExpiresAt = int64ToTime(expires)
	sess.CreatedAt = int64ToTime(created)
	sess.UpdatedAt = int64ToTime(updated)
	return &sess, nil
}
