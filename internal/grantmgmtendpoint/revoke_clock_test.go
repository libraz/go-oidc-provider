package grantmgmtendpoint_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/grantmgmtendpoint"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// slowDeleteStore lets time pass while the grant record is being deleted.
type slowDeleteStore struct {
	store.GrantStore
	pass func()
}

func (s slowDeleteStore) Delete(ctx context.Context, id string) error {
	s.pass()
	return s.GrantStore.Delete(ctx, id)
}

// A code issued before the record was deleted is newer than the request that
// deletes it. The grant must be closed for that code when the DELETE answers.
func TestHandler_RevokeClosesTheGrantForACodeIssuedMeanwhile(t *testing.T) {
	t.Parallel()

	var elapsed atomic.Int64
	f := newFixture(t, func(d *grantmgmtendpoint.Deps) {
		d.RevokeEnabled = true
		start := d.Clock.Now()
		d.Clock = timex.ClockFunc(func() time.Time { return start.Add(time.Duration(elapsed.Load())) })
		d.Grants = slowDeleteStore{d.Grants, func() { elapsed.Store(int64(time.Second)) }}
	})
	f.seedGrant(t, "grant-1")

	resp := f.do(t, http.MethodDelete, "grant-1")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d want 204", resp.StatusCode)
	}
	closed, err := revocation.GrantClosedToIssuance(
		context.Background(), f.store.GrantRevocations(), "grant-1", f.clock.now.Add(time.Second),
	)
	if err != nil {
		t.Fatalf("GrantClosedToIssuance: %v", err)
	}
	if !closed {
		t.Error("the grant is open for a code issued while the DELETE ran")
	}
}
