package oidcsql

import (
	"context"
	"slices"
	"time"
)

// refreshSweepRow is what the refresh sweep reads of one expired record.
type refreshSweepRow struct {
	id        string
	expiresAt int64
	grantID   string
	hasRetry  bool
}

// refreshLiveMargin is how long a grant counts as live past the expiry of its
// last refresh token. A rotation admitted just before that expiry commits a live
// successor later, maybe between the look at the grant and the delete, and a
// replay on that chain is only traced while its older records are there.
const refreshLiveMargin = 10 * time.Minute

// sweepRefreshTokens deletes the expired rotation records of every grant that
// has no live refresh token, and clears the cached retry response of the
// expired records it has to keep. A sweep whose context ends leaves its place
// to the next one, which goes on there and then starts over: the records kept
// at the front would otherwise use up a short deadline on every call.
func (s *Store) sweepRefreshTokens(ctx context.Context, cutoff int64) (int64, error) {
	var total int64
	if from := s.refreshSweepFrom.Swap(nil); from != nil {
		n, err := s.sweepRefreshFrom(ctx, cutoff, *from)
		if total += n; err != nil {
			return total, err
		}
	}
	n, err := s.sweepRefreshFrom(ctx, cutoff, refreshSweepRow{})
	return total + n, err
}

// sweepRefreshFrom walks the expired records after last in batches of
// [sweepBatch], each committed by itself, behind a cursor on (expires_at, id):
// a batch of kept records leaves the table as it was, so without the cursor the
// next one would read it again.
func (s *Store) sweepRefreshFrom(ctx context.Context, cutoff int64, last refreshSweepRow) (int64, error) {
	var total int64
	for {
		page, err := s.refreshSweepPage(ctx, cutoff, last)
		if err != nil {
			err = wrapErr("refreshTokens.GC.page", err)
		}
		var n int64
		if err == nil {
			n, err = s.sweepRefreshPage(ctx, cutoff, page)
			total += n
		}
		if err != nil && ctx.Err() != nil {
			s.refreshSweepFrom.Store(&last)
		}
		if err != nil || len(page) < sweepBatch {
			return total, err
		}
		last = page[len(page)-1]
	}
}

// sweepRefreshPage deletes the records of page whose grant has no live refresh
// token and clears the retry response of the others.
func (s *Store) sweepRefreshPage(ctx context.Context, cutoff int64, page []refreshSweepRow) (int64, error) {
	if len(page) == 0 {
		return 0, nil
	}
	const op = "refreshTokens.GC"
	live, err := s.liveRefreshGrants(ctx, cutoff, page)
	if err != nil {
		return 0, wrapErr(op+".live", err)
	}
	var dead, stale []string
	for _, row := range page {
		switch {
		case !live[row.grantID]:
			dead = append(dead, row.id)
		case row.hasRetry:
			stale = append(stale, row.id)
		}
	}
	n, err := s.sweepIDs(ctx, op, s.queries.refreshGCPrefix, cutoff, dead)
	if err != nil {
		return n, err
	}
	_, err = s.sweepIDs(ctx, op+".retryResponses", s.queries.refreshRetryGCPrefix, cutoff, stale)
	return n, err
}

// refreshSweepPage reads the next expired records after last.
func (s *Store) refreshSweepPage(ctx context.Context, cutoff int64, last refreshSweepRow) ([]refreshSweepRow, error) {
	rows, err := s.db.QueryContext(ctx, s.queries.refreshGCPage,
		cutoff, last.expiresAt, last.expiresAt, last.id, sweepBatch)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	page := make([]refreshSweepRow, 0, sweepBatch)
	for rows.Next() {
		var row refreshSweepRow
		if err := rows.Scan(&row.id, &row.expiresAt, &row.grantID, &row.hasRetry); err != nil {
			return nil, err
		}
		page = append(page, row)
	}
	return page, rows.Err()
}

// liveRefreshGrants returns the grants of page that have a refresh token which
// had not expired [refreshLiveMargin] before cutoff.
func (s *Store) liveRefreshGrants(ctx context.Context, cutoff int64, page []refreshSweepRow) (map[string]bool, error) {
	grants := make([]string, 0, len(page))
	for _, row := range page {
		grants = append(grants, row.grantID)
	}
	slices.Sort(grants)
	query, args := s.sweepInList(s.queries.refreshGCLivePrefix, cutoff-int64(refreshLiveMargin), slices.Compact(grants))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	live := make(map[string]bool)
	for rows.Next() {
		var grant string
		if err := rows.Scan(&grant); err != nil {
			return nil, err
		}
		live[grant] = true
	}
	return live, rows.Err()
}

// sweepIDs runs prefix, a write that ends in an open IN list, on ids.
func (s *Store) sweepIDs(ctx context.Context, op, prefix string, cutoff int64, ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	query, args := s.sweepInList(prefix, cutoff, ids)
	return execRerun(ctx, s.db, op, query, args...)
}

func (s *Store) sweepInList(prefix string, cutoff int64, keys []string) (string, []any) {
	args := make([]any, 0, len(keys)+1)
	args = append(args, cutoff)
	for _, key := range keys {
		args = append(args, key)
	}
	return s.dialect.rebind(prefix + placeholders(len(keys)) + ")"), args
}
