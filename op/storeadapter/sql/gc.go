package oidcsql

import (
	"context"
	"errors"
	"slices"
	"time"
)

// GCStats reports how many rows a single [Store.GC] sweep deleted from
// each table. The counts are per-table so an embedder can publish them
// as a metric and notice a table whose retention has stopped keeping
// up before it becomes an outage.
type GCStats struct {
	// AuthorizationCodes is the number of expired authorization codes
	// deleted. One row is written per completed authorization request,
	// so this is normally the largest count.
	AuthorizationCodes int64

	// PushedAuthRequests is the number of PAR records deleted, a day after
	// they expired, including records that were never redeemed.
	PushedAuthRequests int64

	// Interactions is the number of expired interaction records
	// deleted. A user who abandons a login leaves one behind.
	Interactions int64

	// Sessions is the number of expired sessions deleted. A session
	// that the user logged out of is removed at logout and never
	// reaches the sweep.
	Sessions int64

	// RefreshTokens is the number of refresh-token rotation records
	// deleted. The count lags the others: a record is reclaimed only
	// once every refresh token issued under the same grant has expired,
	// so a grant a client keeps refreshing contributes nothing to this
	// figure however many rotations it has been through.
	RefreshTokens int64

	// AccessTokens is the number of expired rows deleted from the
	// access-token registry.
	AccessTokens int64

	// OpaqueAccessTokens is the number of expired opaque access tokens
	// deleted.
	OpaqueAccessTokens int64

	// GrantRevocations is the number of expired grant tombstones and
	// revoked-jti denylist rows deleted, counted together.
	GrantRevocations int64

	// ConsumedJTIs is the number of expired consumed-jti markers deleted.
	ConsumedJTIs int64

	// DeviceCodes is the number of expired device codes deleted.
	DeviceCodes int64

	// CIBARequests is the number of expired CIBA requests deleted.
	CIBARequests int64
}

// Total returns the sum of every per-table count.
func (s GCStats) Total() int64 {
	return s.AuthorizationCodes + s.PushedAuthRequests + s.Interactions + s.Sessions + s.RefreshTokens +
		s.AccessTokens + s.OpaqueAccessTokens + s.GrantRevocations + s.ConsumedJTIs +
		s.DeviceCodes + s.CIBARequests
}

// GC deletes rows whose expires_at has passed from the tables that
// accumulate rows the request path never reclaims itself: authorization
// codes, PAR records, interactions, sessions, refresh-token rotation
// records, access-token registry rows, opaque access tokens, grant
// revocations (tombstones and the revoked-jti denylist), consumed JTIs,
// device codes and CIBA requests. A row is deleted only when its expires_at is strictly
// before cutoff, so passing a cutoff in the past retains a grace window
// for forensics; passing the current time reclaims everything expired.
// Rows whose expires_at is zero are treated as "no expiry" and are
// never deleted.
//
// A PAR record goes a day later than the others: a request_uri presented in
// time is redeemed when the login completes, which may be well past the
// record's own expiry.
//
// Deleting an expired access-token, revocation or consumed-JTI row never
// weakens replay detection or revocation: an expired row is by contract
// the same as an absent one, and a tombstone's expiry is computed by the
// OP with a grace window past the last token it can revoke.
//
// Refresh tokens carry one further condition, because their own expiry
// is not what decides whether they are still needed. Replay revocation
// (RFC 9700 §2.2.2) resolves a chain root before cascading, and the root
// is the oldest token in its chain and so the first to expire; deleting
// it while a descendant is still redeemable would make every later
// replay on that chain unresolvable. The sweep therefore reclaims an
// expired record only once no refresh token issued under the same grant
// is still live, or was ten minutes before cutoff: a rotation may still be
// writing its successor. That is coarser than the chain — a grant can carry more
// than one chain — which over-retains and never under-retains. A client
// that keeps refreshing holds its whole rotation history; the history is
// reclaimed when it stops.
//
// The refresh sweep is the expensive one: it reads every expired record,
// those it keeps included, and looks up their grants. Reading 500000 kept
// records took 5 to 20 seconds in a test. Schedule it accordingly on a large
// table. It runs after the others, so that it cannot take their time.
//
// A refresh-token row retained that way may still carry the sealed
// response the RFC 9700 delivery grace window cached against it. That
// response is bounded by the predecessor's own expiry, not by the
// grant's, so GC clears the column on the row's own expiry rather than
// waiting for the row to go. Clearing it removes no row and therefore
// contributes to no count.
//
// The adapter does not sweep on its own. It starts no goroutine,
// because a library that is handed a *sql.DB has no standing to decide
// when the process it lives in should do background work: the embedder
// knows whether this replica is the one that should sweep, how the work
// interleaves with their traffic, and when to stop. Call GC from an
// existing scheduler — a cron job, a leader-elected worker — or run
// [Store.RunGC] on a goroutine of your own. It runs on the *sql.DB the
// Store was constructed with, so scheduling it needs no second
// connection pool and no second Store.
//
// A table the configuration may leave uncreated (schema/TABLES.md lists
// its condition) is skipped when it does not exist; any other missing
// table fails its sweep.
//
// A failing sweep does not stop the others: GC runs every sweep, returns
// the counts that landed alongside the joined errors, and a caller that
// publishes the stats records the work that did land.
//
// Each sweep deletes in batches of a few hundred rows and commits every batch
// by itself, so ctx can carry a deadline: a GC that is cut short keeps what it
// deleted, returns it in the stats together with the error, and the next call
// goes on from there. A first GC over a large backlog can be spread over
// several calls that way. The Store remembers in memory how far the refresh
// sweep came; a process that runs one GC and exits starts it at the oldest
// record each time, and needs a deadline that covers the records kept. Leave
// time, too, for what expires between two calls, or the tables swept later
// are never reached.
//
// The access-token, opaque access-token and grant-revocation substores also
// expose their own GC method, reachable through the matching accessor, for a
// caller that wants to reclaim one table on its own schedule;
// [store.ConsumedJTIStore] does not declare GC on its interface, so that one
// is reachable only through this method. The device-code and CIBA substores
// have the same GC method without their interfaces declaring it; reach it by
// asserting the accessor's result to
// interface{ GC(context.Context, time.Time) (int, error) }. Saving a device
// code or a CIBA request removes only an expired row that holds the same key,
// so without a scheduled GC these two tables grow like the others.
//
// GC must not be reachable from an HTTP route; run it from the
// embedder's scheduler.
func (s *Store) GC(ctx context.Context, cutoff time.Time) (GCStats, error) {
	var stats GCStats
	query := func(q string, before int64) func(context.Context, time.Time) (int64, error) {
		return func(ctx context.Context, _ time.Time) (int64, error) {
			return deleteInBatches(ctx, s.db, "delete", q, before)
		}
	}
	cut := timeToInt64(cutoff)
	widen := func(f func(context.Context, time.Time) (int, error)) func(context.Context, time.Time) (int64, error) {
		return func(ctx context.Context, c time.Time) (int64, error) {
			n, err := f(ctx, c)
			return int64(n), err
		}
	}
	sweeps := []struct {
		name  string
		table string // WithNaming key; set for tables a configuration may leave uncreated
		run   func(ctx context.Context, cutoff time.Time) (int64, error)
		count *int64
	}{
		{"authorizationCodes", "authorization_codes", query(s.queries.authCodeGC, cut), &stats.AuthorizationCodes},
		{"pushedAuthRequests", "par_records", query(s.queries.parGC, timeToInt64(cutoff.Add(-parRetention))), &stats.PushedAuthRequests},
		{"interactions", "interactions", query(s.queries.interactionGC, cut), &stats.Interactions},
		{"sessions", "sessions", query(s.queries.sessionGC, cut), &stats.Sessions},
		{"accessTokens", "access_tokens", widen(s.accessTokensImpl.GC), &stats.AccessTokens},
		{"opaqueAccessTokens", "opaque_access_tokens", widen(s.opaqueAccessTokensImpl.GC), &stats.OpaqueAccessTokens},
		{"grantRevocations", "grant_revocations", widen(s.grantRevocationsImpl.GC), &stats.GrantRevocations},
		{"consumedJTIs", "consumed_jtis", s.jtisImpl.GC, &stats.ConsumedJTIs},
		{"deviceCodes", "device_codes", widen(s.deviceCodesImpl.GC), &stats.DeviceCodes},
		{"cibaRequests", "ciba_requests", widen(s.cibaRequestsImpl.GC), &stats.CIBARequests},
		// Last, because it takes time on every call for the records it keeps.
		{"refreshTokens", "refresh_tokens", func(ctx context.Context, _ time.Time) (int64, error) {
			return s.sweepRefreshTokens(ctx, cut)
		}, &stats.RefreshTokens},
	}
	var errs []error
	for _, sweep := range sweeps {
		if !tableRequired(sweep.table) {
			cols, err := s.columnSet(ctx, s.names.byKey(sweep.table))
			if err != nil {
				errs = append(errs, wrapErr("gc."+sweep.name, err))
				continue
			}
			if len(cols) == 0 {
				continue
			}
		}
		// A failing sweep may still report rows it removed before failing
		// (grant revocations delete from two tables), so count first.
		n, err := sweep.run(ctx, cutoff)
		*sweep.count = n
		if err != nil {
			errs = append(errs, wrapErr("gc."+sweep.name, err))
		}
	}
	return stats, errors.Join(errs...)
}

// RunGC sweeps once immediately and then every interval until ctx is
// done, using the adapter's clock for the cutoff so every expired row is
// reclaimed. Each sweep's stats and error go to report when it is
// non-nil; a failed sweep does not stop the loop, the next tick retries.
// RunGC blocks on the caller's goroutine and returns nil once ctx is
// done, or an error at once when interval is not positive:
//
//	go func() {
//		if err := store.RunGC(ctx, time.Hour, report); err != nil {
//			log.Print(err)
//		}
//	}()
//
// Stable since v1.5.
func (s *Store) RunGC(ctx context.Context, interval time.Duration, report func(GCStats, error)) error {
	if interval <= 0 {
		return errors.New("oidcsql: RunGC interval must be positive")
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		stats, err := s.GC(ctx, s.clock.Now())
		if ctx.Err() != nil {
			return nil
		}
		if report != nil {
			report(stats, err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// sweepBatch caps the rows one statement of a sweep deletes. On MySQL 8.4 the
// time goes into the rows, not the search or the commit: 0.3 s for 500, 2.1 s
// for 5000, and 1000 cleared a million rows in 3m48 instead of 4m56.
const sweepBatch = 500

// deleteInBatches runs query, a [Dialect.deleteBatch], until no full batch is
// left. Each batch is committed by itself on a pool, so a sweep that fails or is
// cut short keeps, and returns with the error, what the batches before deleted.
// On MySQL two sweeps, or a sweep and a write of the same rows, can deadlock;
// the batch that was given up is run again ([execRerun]).
func deleteInBatches(ctx context.Context, e execer, op, query string, args ...any) (int64, error) {
	args = append(slices.Clone(args), sweepBatch)
	var total int64
	for {
		n, err := execRerun(ctx, e, op, query, args...)
		if err != nil {
			return total, err
		}
		total += n
		if n < sweepBatch {
			return total, nil
		}
	}
}

// parRetention is how long GC keeps a pushed authorization request past its
// own ExpiresAt. Find gates expiry at presentation, and a login it admitted
// may still redeem the record an hour or more later; a day clears every such
// login.
const parRetention = 24 * time.Hour
