package lockout_test

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// recordFailure counts one wrong guess against subject, as a factor does.
func recordFailure(ctx context.Context, c *lockout.Counter, subject string) (lockout.Outcome, error) {
	attempt, err := c.Reserve(ctx, subject)
	if err != nil {
		return lockout.Outcome{}, err
	}
	return attempt.Fail(ctx), nil
}

// succeed runs one accepted check against subject.
func succeed(ctx context.Context, c *lockout.Counter, subject string) error {
	attempt, err := c.Reserve(ctx, subject)
	if err != nil {
		return err
	}
	return attempt.Succeed(ctx)
}

// newSeededCounter returns a counter whose store already holds rec.
func newSeededCounter(t *testing.T, clock *fakeClock, rec *store.AuthnLockoutRecord) (*lockout.Counter, store.AuthnLockoutStore) {
	t.Helper()
	st := inmem.New(inmem.WithClock(clock)).AuthnLockouts()
	if ok, err := st.CompareAndSwap(context.Background(), 0, rec); err != nil || !ok {
		t.Fatalf("seed CompareAndSwap = (%t, %v)", ok, err)
	}
	c, err := lockout.New(st, clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	return c, st
}
