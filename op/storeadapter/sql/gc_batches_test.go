package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// expiredRow writes the i-th expired row of one table.
type expiredRow func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error

// sweptTables lists every table Store.GC deletes from.
func sweptTables() map[string]struct {
	save  expiredRow
	count func(oidcsql.GCStats) int64
} {
	type table = struct {
		save  expiredRow
		count func(oidcsql.GCStats) int64
	}
	id := func(i int) string { return fmt.Sprintf("dead-%04d", i) }
	return map[string]table{
		"oidc_authorization_codes": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
				ID: id(i), ClientID: "c", Subject: "u", GrantID: "g", RedirectURI: "https://rp.example/cb",
				Scope: []string{"openid"}, ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.AuthorizationCodes }},
		"oidc_par_records": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.PushedAuthRequests().Save(ctx, &store.PushedAuthRequest{
				URI: id(i), ClientID: "c", RawParams: []byte("a=b"), ExpiresAt: now.Add(-parRetention - time.Hour), CreatedAt: now.Add(-48 * time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.PushedAuthRequests }},
		"oidc_interactions": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.Interactions().Save(ctx, &store.Interaction{
				ID: id(i), ClientID: "c", Step: "login", RawState: []byte("{}"),
				ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.Interactions }},
		"oidc_sessions": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.Sessions().Save(ctx, &store.Session{
				ID: id(i), Subject: "u", AuthTime: now, ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.Sessions }},
		"oidc_refresh_tokens": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.RefreshTokens().Save(ctx, &store.RefreshToken{
				ID: id(i), ClientID: "c", Subject: "u", GrantID: fmt.Sprintf("g-%d", i/3), Scope: []string{"openid"},
				ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.RefreshTokens }},
		"oidc_access_tokens": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.AccessTokens().Register(ctx, store.AccessTokenRecord{
				JTI: id(i), GrantID: "g", Subject: "u", ClientID: "c", IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.AccessTokens }},
		"oidc_opaque_access_tokens": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.OpaqueAccessTokens().Save(ctx, &store.OpaqueAccessToken{
				ID: id(i), GrantID: "g", Subject: "u", ClientID: "c", Audience: "https://api.example.com",
				IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.OpaqueAccessTokens }},
		"oidc_grant_revocations": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.GrantRevocations().RevokeGrant(ctx, store.GrantTombstone{GrantID: id(i), RevokedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)})
		}, func(st oidcsql.GCStats) int64 { return st.GrantRevocations }},
		"oidc_revoked_jtis": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.GrantRevocations().RevokeJTI(ctx, store.RevokedJTI{JTI: id(i), GrantID: "g", ExpiresAt: now.Add(-time.Hour)})
		}, func(st oidcsql.GCStats) int64 { return st.GrantRevocations }},
		"oidc_consumed_jtis": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.ConsumedJTIs().Mark(ctx, id(i), now.Add(-time.Hour))
		}, func(st oidcsql.GCStats) int64 { return st.ConsumedJTIs }},
		"oidc_device_codes": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.DeviceCodes().Save(ctx, &store.DeviceCode{
				ID: id(i), ClientID: "c", UserCode: id(i), Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.DeviceCodes }},
		"oidc_ciba_requests": {func(ctx context.Context, s *oidcsql.Store, i int, now time.Time) error {
			return s.CIBARequests().Save(ctx, &store.CIBARequest{
				ID: id(i), ClientID: "c", Subject: "u", Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
			})
		}, func(st oidcsql.GCStats) int64 { return st.CIBARequests }},
	}
}

// gcBacklog is more rows than two batches of a sweep hold.
const gcBacklog = 1100

// A sweep that fails near its end keeps, and reports, what it deleted before,
// and the next one deletes the rest.
func TestSQLite_GC_KeepsProgressWhenCutShort(t *testing.T) {
	t.Parallel()

	for table, tc := range sweptTables() {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, db, now := openSweepStore(t)
			for i := range gcBacklog {
				if err := tc.save(ctx, s, i, now); err != nil {
					t.Fatalf("save row %d: %v", i, err)
				}
			}
			if got := countRows(t, db, table); got != gcBacklog {
				t.Fatalf("seeded %d rows, want %d", got, gcBacklog)
			}
			trigger := "CREATE TRIGGER cut BEFORE DELETE ON " + table + //nolint:gosec // table is a constant of this test file.
				" WHEN (SELECT COUNT(*) FROM " + table + ") <= 300 BEGIN SELECT RAISE(ABORT, 'cut short'); END"
			if _, err := db.ExecContext(ctx, trigger); err != nil {
				t.Fatalf("create trigger: %v", err)
			}

			stats, err := s.GC(ctx, now)
			if err == nil || !strings.Contains(err.Error(), "cut short") {
				t.Fatalf("GC error = %v, want the failure of the last batch", err)
			}
			left := countRows(t, db, table)
			if left == 0 || left == gcBacklog || tc.count(stats) != int64(gcBacklog-left) {
				t.Fatalf("GC cut short reported %d deleted and left %d of %d rows, want a part deleted and reported", tc.count(stats), left, gcBacklog)
			}

			if _, err := db.ExecContext(ctx, "DROP TRIGGER cut"); err != nil {
				t.Fatalf("drop trigger: %v", err)
			}
			stats, err = s.GC(ctx, now)
			if err != nil || tc.count(stats) != int64(left) || countRows(t, db, table) != 0 {
				t.Fatalf("next GC = %d deleted, %v, %d rows left; want the %d that were left", tc.count(stats), err, countRows(t, db, table), left)
			}
		})
	}
}

// The refresh sweep passes over the records of live grants, however many
// batches they fill, clears their cached retry responses, and still reaches the
// dead ones behind them.
func TestSQLite_GC_RefreshSweepPassesKeptRecords(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, db, now := openSweepStore(t)
	// The kept records share one expiry, so only the id orders them.
	for i := range gcBacklog {
		saveRefresh(t, s, fmt.Sprintf("kept-%04d", i), "g-live", now.Add(-2*time.Hour))
	}
	saveRefresh(t, s, "tip", "g-live", now.Add(time.Hour))
	saveRefresh(t, s, "dead", "g-dead", now.Add(-time.Hour))
	if _, err := db.ExecContext(ctx, "UPDATE oidc_refresh_tokens SET retry_response = 'sealed'"); err != nil {
		t.Fatalf("seed retry responses: %v", err)
	}

	stats, err := s.GC(ctx, now)
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if got := countRows(t, db, "oidc_refresh_tokens"); stats.RefreshTokens != 1 || got != gcBacklog+1 {
		t.Errorf("GC deleted %d and left %d rows, want the dead grant's row deleted and %d left", stats.RefreshTokens, got, gcBacklog+1)
	}
	if got := countRows(t, db, "oidc_refresh_tokens WHERE retry_response IS NOT NULL"); got != 1 {
		t.Errorf("%d cached retry responses are left, want only the live token's", got)
	}
}

// With a deadline too short for the whole sweep every table is still swept: the
// other tables on the first call, because the refresh sweep runs last, and over
// the next calls the dead refresh tokens behind records that have to stay.
func TestSQLite_GC_ReachesEveryTableOverSeveralCalls(t *testing.T) {
	t.Parallel()

	ctx, now := t.Context(), contract.Reference
	slow := &slowConnector{
		driver: openPoolDB(t).Driver(),
		dsn:    "file:" + t.TempDir() + "/slow.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(60000)",
	}
	db := databasesql.OpenDB(slow)
	t.Cleanup(func() { _ = db.Close() })
	s, err := oidcsql.New(db, oidcsql.SQLite(), oidcsql.WithClock(&fixedClock{now: now}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	for table, tc := range sweptTables() {
		if err := tc.save(ctx, s, 0, now); err != nil {
			t.Fatalf("save into %s: %v", table, err)
		}
	}
	// Three pages of records to keep, all older than the dead one.
	for i := range gcBacklog {
		saveRefresh(t, s, fmt.Sprintf("kept-%04d", i), "g-live", now.Add(-2*time.Hour))
	}
	saveRefresh(t, s, "tip", "g-live", now.Add(time.Hour))

	// cutGC ends the context when the sweep asks for its second page.
	cutGC := func() error {
		cutCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		pages := 0
		slow.set(func(query string) time.Duration {
			if strings.HasPrefix(query, "SELECT id, expires_at, grant_id") {
				if pages++; pages == 2 {
					cancel()
					return time.Hour
				}
			}
			return 0
		})
		defer slow.set(nil)
		_, err := s.GC(cutCtx, now)
		return err
	}
	if err := cutGC(); err == nil {
		t.Fatal("the first GC was not cut short, so the case proves nothing")
	}
	for table := range sweptTables() {
		if left := countRows(t, db, table); table != "oidc_refresh_tokens" && left != 0 {
			t.Errorf("%d expired rows are left in %s after a GC that ended in the refresh sweep", left, table)
		}
	}
	for range 3 {
		_ = cutGC()
	}
	if left := countRows(t, db, "oidc_refresh_tokens"); left != gcBacklog+1 {
		t.Errorf("%d refresh tokens are left, want the %d of the live grant", left, gcBacklog+1)
	}
}

// A rotation admitted just before the last token of a chain expired may commit
// its successor after the sweep looked for a live one, so the older records stay
// a little longer.
func TestSQLite_GC_KeepsAChainWhoseLastTokenJustExpired(t *testing.T) {
	t.Parallel()

	s, db, now := openSweepStore(t)
	saveRefresh(t, s, "root", "g", now.Add(-time.Hour))
	saveRefresh(t, s, "tip", "g", now.Add(-time.Minute))
	if _, err := s.GC(t.Context(), now); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if got := countRows(t, db, "oidc_refresh_tokens"); got != 2 {
		t.Errorf("%d records are left a minute after the last expiry, want both", got)
	}
	if _, err := s.GC(t.Context(), now.Add(time.Hour)); err != nil {
		t.Fatalf("GC an hour later: %v", err)
	}
	if got := countRows(t, db, "oidc_refresh_tokens"); got != 0 {
		t.Errorf("%d records are left an hour after the last expiry, want none", got)
	}
}

func saveRefresh(t *testing.T, s *oidcsql.Store, id, grant string, expires time.Time) {
	t.Helper()
	if err := s.RefreshTokens().Save(t.Context(), &store.RefreshToken{
		ID: id, ClientID: "c", Subject: "u", GrantID: grant, Scope: []string{"openid"}, ExpiresAt: expires, CreatedAt: expires.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("Save %s: %v", id, err)
	}
}
