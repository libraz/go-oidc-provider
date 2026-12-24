package op

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// brokenLockouts fails its reads once err is set.
type brokenLockouts struct {
	store.AuthnLockoutStore
	err error
}

func (s *brokenLockouts) Get(ctx context.Context, subject string) (*store.AuthnLockoutRecord, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.AuthnLockoutStore.Get(ctx, subject)
}

// TestLockoutCounter_WritesToTheOperationalLogger: a lockout attempt that could
// not be returned shows only in the [WithLogger] log.
func TestLockoutCounter_WritesToTheOperationalLogger(t *testing.T) {
	t.Parallel()

	var log bytes.Buffer
	locks := &brokenLockouts{AuthnLockoutStore: inmem.New().AuthnLockouts()}
	counter := newLockoutCounter(&config{
		authnLockoutStore: locks, logger: slog.New(slog.NewTextHandler(&log, nil)),
	})
	attempt, err := counter.Reserve(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	locks.err = errors.New("connection refused")
	attempt.Cancel(t.Context())
	if !strings.Contains(log.String(), "connection refused") {
		t.Errorf("log = %q, want the store fault", log.String())
	}
}
