package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

// cibaRequestStore is the SQL implementation of
// [store.CIBARequestStore] (OpenID Connect CIBA Core 1.0). Like the
// device-code substore it sits outside the atomic-routing cluster: the
// approve→consume compare-and-swap embedded in Consume is the
// single-use guarantee, so the handle never carries a *sql.Tx.
type cibaRequestStore struct {
	parent *Store
}

func newCIBARequestStore(s *Store) *cibaRequestStore {
	return &cibaRequestStore{parent: s}
}

func (s *cibaRequestStore) runner() runner { return pickRunner(s.parent, nil) }

func (s *cibaRequestStore) now() int64 { return timeToInt64(s.parent.clock.Now()) }

// Save honours the hash-on-store contract: the raw auth_req_id is the
// bearer secret the client polls with, so the row is keyed on its
// SHA-256 digest and the raw value never reaches the database.
func (s *cibaRequestStore) Save(ctx context.Context, req *store.CIBARequest) error {
	if req == nil {
		return errors.New("oidcsql: nil CIBA request")
	}
	status := req.Status
	if status == 0 {
		status = store.CIBARequestStatusPending
	}
	idDigest := patterns.Digest(req.ID)
	reclaim := func(ctx context.Context) error {
		_, err := execRerun(ctx, s.runner(), "reclaim id", s.parent.queries.cibaReclaimID, idDigest, s.now())
		return err
	}
	err := insertReclaimingExpired(ctx, reclaim, func() error {
		_, err := execRerun(ctx, s.runner(), "insert", s.parent.queries.cibaSave,
			idDigest, req.ClientID, req.Subject,
			encodeStrings(req.Scope), encodeStrings(req.Resource), encodeStrings(req.ACRValues), req.ACR,
			req.BindingMessage, req.UserCode, req.DPoPJKT, req.MTLSCertS256,
			int64(req.Interval), int64(status), timeToInt64(req.AuthTime), req.DenyReason,
			int64(req.PollViolations), timePtrToInt64Ptr(req.LastPolledAt),
			timeToInt64(req.ExpiresAt), timeToInt64(req.IssuedAt), encodeStrings(req.AMR))
		return err
	})
	if err != nil {
		if isDuplicate(err) {
			return store.ErrAlreadyExists
		}
		return wrapErr("ciba.Save", err)
	}
	return nil
}

// GC drops every row whose expires_at is strictly before cutoff, in the shape
// the token substores have. [Store.GC] calls it.
func (s *cibaRequestStore) GC(ctx context.Context, cutoff time.Time) (int, error) {
	n, err := deleteInBatches(ctx, s.runner(), "ciba.GC", s.parent.queries.cibaGC, timeToInt64(cutoff))
	return int(n), err
}

func (s *cibaRequestStore) FindByAuthReqID(ctx context.Context, authReqID string) (*store.CIBARequest, error) {
	idDigest := patterns.Digest(authReqID)
	rec, err := findByDigest(s.parent.clock, idDigest, func(r *store.CIBARequest) time.Time { return r.ExpiresAt },
		func() (*store.CIBARequest, string, error) {
			return s.scanOne(ctx, s.parent.queries.cibaFind, idDigest)
		})
	if err != nil {
		return nil, err
	}
	rec.ID = authReqID
	return rec, nil
}

func (s *cibaRequestStore) Approve(ctx context.Context, authReqID, subject, acr string, authTime time.Time) error {
	return s.ApproveWithAuthContext(ctx, authReqID, subject, acr, nil, authTime)
}

// ApproveWithAuthContext implements [store.CIBARequestStoreAuthContext].
func (s *cibaRequestStore) ApproveWithAuthContext(
	ctx context.Context, authReqID, subject, acr string, amr []string, authTime time.Time,
) error {
	idDigest := patterns.Digest(authReqID)
	res, err := s.runner().ExecContext(ctx, s.parent.queries.cibaApprove,
		int64(store.CIBARequestStatusApproved), subject, acr, encodeStrings(amr), timeToInt64(authTime),
		idDigest, int64(store.CIBARequestStatusPending), subject, "", s.now())
	if err != nil {
		return wrapErr("ciba.Approve", err)
	}
	return s.afterTransition(ctx, idDigest, res)
}

func (s *cibaRequestStore) Deny(ctx context.Context, authReqID, reason string) error {
	idDigest := patterns.Digest(authReqID)
	res, err := s.runner().ExecContext(ctx, s.parent.queries.cibaDeny,
		int64(store.CIBARequestStatusDenied), reason,
		idDigest, int64(store.CIBARequestStatusPending), s.now())
	if err != nil {
		return wrapErr("ciba.Deny", err)
	}
	return s.afterTransition(ctx, idDigest, res)
}

func (s *cibaRequestStore) RecordPoll(ctx context.Context, authReqID string, when time.Time, nextInterval time.Duration) error {
	return recordPollUpdate(ctx, s.runner(), s.parent.queries.cibaRecordPoll, "ciba.RecordPoll",
		patterns.Digest(authReqID), when, nextInterval, s.now(),
		func() error {
			_, err := s.FindByAuthReqID(ctx, authReqID)
			return err
		})
}

func (s *cibaRequestStore) IncrementPollViolation(ctx context.Context, authReqID string) (uint8, error) {
	return bumpSaturatingCounter(ctx, s.runner(),
		s.parent.queries.cibaViolationIncr, s.parent.queries.cibaViolationRead,
		"ciba.IncrementPollViolation", patterns.Digest(authReqID), s.now())
}

func (s *cibaRequestStore) Consume(ctx context.Context, authReqID string) (*store.CIBARequest, error) {
	idDigest := patterns.Digest(authReqID)
	scan := func() (*store.CIBARequest, string, error) {
		return s.scanOne(ctx, s.parent.queries.cibaFind, idDigest)
	}
	rec, err := consumeApproved(s.parent.clock,
		func(r *store.CIBARequest) time.Time { return r.ExpiresAt },
		func(r *store.CIBARequest) store.CIBARequestStatus { return r.Status },
		store.CIBARequestStatusApproved, store.CIBARequestStatusConsumed, scan,
		func() error {
			return consumeUpdate(ctx, s.runner(), s.parent.queries.cibaConsume, "ciba.Consume", idDigest,
				int64(store.CIBARequestStatusConsumed), int64(store.CIBARequestStatusApproved), s.now(),
				func() (bool, error) {
					replay, _, err := scan()
					return err == nil && replay.Status == store.CIBARequestStatusConsumed, err
				})
		})
	if err != nil {
		return nil, err
	}
	rec.Status = store.CIBARequestStatusConsumed
	rec.ID = authReqID
	return rec, nil
}

// afterTransition resolves the outcome of an Approve/Deny CAS (see
// [transitionMiss]).
func (s *cibaRequestStore) afterTransition(ctx context.Context, idDigest string, res databasesql.Result) error {
	return transitionMiss(res, "ciba.transition", s.parent.clock, func() (time.Time, error) {
		rec, _, err := s.scanOne(ctx, s.parent.queries.cibaFind, idDigest)
		if err != nil {
			return time.Time{}, err
		}
		return rec.ExpiresAt, nil
	})
}

// scanOne runs query with args and decodes a single CIBA row. Expiry
// is NOT applied here: the find queries omit the SQL expiry guard so
// every caller applies the same Go isExpired helper, rather
// than depending on the dialect's own comparison.
func (s *cibaRequestStore) scanOne(ctx context.Context, query string, args ...any) (*store.CIBARequest, string, error) {
	var (
		c          store.CIBARequest
		stored     string
		scope      []byte
		resource   []byte
		acrValues  []byte
		amr        []byte
		interval   int64
		status     int64
		authTime   int64
		violations int64
		lastPolled *int64
		expires    int64
		issued     int64
	)
	err := s.runner().QueryRowContext(ctx, query, args...).Scan(
		&stored, &c.ClientID, &c.Subject, &scope, &resource, &acrValues, &c.ACR,
		&c.BindingMessage, &c.UserCode, &c.DPoPJKT, &c.MTLSCertS256,
		&interval, &status, &authTime, &c.DenyReason, &violations,
		&lastPolled, &expires, &issued, &amr,
	)
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, "", store.ErrNotFound
	}
	if err != nil {
		return nil, "", wrapErr("ciba.scan", err)
	}
	sc, err := decodeStrings(scope)
	if err != nil {
		return nil, "", err
	}
	rs, err := decodeStrings(resource)
	if err != nil {
		return nil, "", err
	}
	acr, err := decodeStrings(acrValues)
	if err != nil {
		return nil, "", err
	}
	if c.AMR, err = decodeStrings(amr); err != nil {
		return nil, "", err
	}
	c.ID = stored
	c.Scope = sc
	c.Resource = rs
	c.ACRValues = acr
	c.Interval = time.Duration(interval)
	c.Status = store.CIBARequestStatus(uint8(status)) //nolint:gosec // status is a small enum bound by the writer.
	c.AuthTime = int64ToTime(authTime)
	c.PollViolations = uint8(violations) //nolint:gosec // capped at 255 by the update guard.
	c.LastPolledAt = int64PtrToTimePtr(lastPolled)
	c.ExpiresAt = int64ToTime(expires)
	c.IssuedAt = int64ToTime(issued)
	return &c, stored, nil
}
