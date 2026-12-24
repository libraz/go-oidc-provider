//go:build testcontainers

package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_SSFClaimDueReadsNoBacklogPastAStreamsShare queues one stream's
// large due backlog ahead of two other streams' due events and counts,
// from the session's handler statistics, the index and row reads a claim
// taking one event per stream makes: the same number for a backlog three times
// as long. The number depends on the server, 22 on 8.4 and 38 on 8.0.20, which
// groups the streams in a temporary table and reads more in the first statement
// after ANALYZE, so the test compares the two backlogs.
func TestMySQL_SSFClaimDueReadsNoBacklogPastAStreamsShare(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testClaimDueReadsNoBacklog)
}

func testClaimDueReadsNoBacklog(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	openDB := newMySQLServerDBFactory(t, image, false)
	short, long := claimReads(t, openDB(t), ssfClaimBacklog), claimReads(t, openDB(t), 3*ssfClaimBacklog)
	t.Logf("a claim reads %d rows and index entries", long)
	if short != long || long > ssfClaimBacklog/2 {
		t.Fatalf("ClaimDue made %d handler reads over a backlog of %d and %d over one of %d, want the same few",
			short, ssfClaimBacklog, long, 3*ssfClaimBacklog)
	}
}

// claimReads counts the handler reads of one claim over a backlog.
func claimReads(t *testing.T, db *databasesql.DB, backlog int) int64 {
	t.Helper()
	ctx := t.Context()
	// One session, so its handler counters cover exactly the claim.
	db.SetMaxOpenConns(1)
	s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(&fixedClock{now: contract.Reference}))
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	events := s.SSFEvents()
	for i := range backlog {
		ev := ssfClaimEvent(fmt.Sprintf("a-%03d", i), "stream-a", contract.Reference.Add(-time.Hour+time.Duration(i)*time.Second))
		if err := events.Enqueue(ctx, ev); err != nil {
			t.Fatalf("Enqueue %s: %v", ev.JTI, err)
		}
	}
	for _, ev := range []*store.SSFEvent{
		ssfClaimEvent("b-0", "stream-b", contract.Reference.Add(-time.Minute)),
		ssfClaimEvent("c-0", "stream-c", contract.Reference.Add(-time.Minute)),
		ssfClaimEvent("c-1", "stream-c", contract.Reference.Add(-time.Second)),
	} {
		if err := events.Enqueue(ctx, ev); err != nil {
			t.Fatalf("Enqueue %s: %v", ev.JTI, err)
		}
	}
	if _, err := db.ExecContext(ctx, "ANALYZE TABLE oidc_ssf_events"); err != nil {
		t.Fatalf("ANALYZE: %v", err)
	}

	if _, err := db.ExecContext(ctx, "FLUSH STATUS"); err != nil {
		t.Fatalf("FLUSH STATUS: %v", err)
	}
	got, err := events.ClaimDue(ctx, contract.Reference, 3, 1, time.Minute)
	if err != nil {
		t.Fatalf("ClaimDue: %v", err)
	}
	read := mysqlHandlerReads(t, db)

	jtis := make([]string, 0, len(got))
	for _, ev := range got {
		jtis = append(jtis, ev.JTI)
	}
	slices.Sort(jtis)
	if want := []string{"a-000", "b-0", "c-0"}; !slices.Equal(jtis, want) {
		t.Fatalf("ClaimDue(n=3, perStream=1) = %v, want %v", jtis, want)
	}
	return read
}

// mysqlHandlerReads sums this session's Handler_read_* counters.
func mysqlHandlerReads(t *testing.T, db *databasesql.DB) int64 {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), "SHOW SESSION STATUS LIKE 'Handler_read%'")
	if err != nil {
		t.Fatalf("SHOW SESSION STATUS: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var total int64
	for rows.Next() {
		var (
			name string
			n    int64
		)
		if err := rows.Scan(&name, &n); err != nil {
			t.Fatalf("scan status: %v", err)
		}
		if !strings.HasPrefix(name, "Handler_read_") {
			continue
		}
		total += n
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("status rows: %v", err)
	}
	return total
}
