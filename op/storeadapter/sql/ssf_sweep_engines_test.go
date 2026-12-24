//go:build testcontainers

package oidcsql_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store/contract"
)

func TestPostgres_SSFConcurrentSweeps(t *testing.T) {
	t.Parallel()
	testConcurrentSSFSweeps(t, newPostgresFactory(t))
}

func TestMySQL_SSFConcurrentSweeps(t *testing.T) {
	t.Parallel()
	testConcurrentSSFSweeps(t, newMySQLFactory(t))
}

// testConcurrentSSFSweeps runs the hourly sweep of several replicas at once:
// none fails, and together they delete and count every expired event once.
func testConcurrentSSFSweeps(t *testing.T, f contract.Factory) { //nolint:thelper // a test body: a failure names its own line.
	events := ssfFactory(f)(t).Events
	const backlog = 1700
	for i := range backlog {
		ev := ssfClaimEvent(fmt.Sprintf("jti-%04d", (i*7)%backlog), "stream-a", contract.Reference)
		ev.ExpiresAt = contract.Reference.Add(-time.Duration(i%13) * time.Second)
		if err := events.Enqueue(t.Context(), ev); err != nil {
			t.Fatalf("Enqueue %s: %v", ev.JTI, err)
		}
	}

	var (
		wg      sync.WaitGroup
		deleted [4]int
		errs    [4]error
	)
	for i := range deleted {
		wg.Go(func() { deleted[i], errs[i] = events.DeleteExpired(t.Context(), contract.Reference) })
	}
	wg.Wait()
	total := 0
	for i := range deleted {
		if errs[i] != nil {
			t.Errorf("sweep %d: %v", i, errs[i])
		}
		total += deleted[i]
	}
	if total != backlog {
		t.Errorf("the sweeps deleted %v, %d together; want %d", deleted, total, backlog)
	}
	if left, err := events.DeleteExpired(t.Context(), contract.Reference); err != nil || left != 0 {
		t.Errorf("DeleteExpired afterwards = %d, %v; want nothing left", left, err)
	}
}
