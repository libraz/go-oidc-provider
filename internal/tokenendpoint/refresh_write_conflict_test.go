package tokenendpoint_test

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/commitretry"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// consumeConflictStore has the database give up a refresh transaction in favour
// of another one while the presented token is being consumed.
type consumeConflictStore struct {
	store.Store
	left, met *atomic.Int32
	wait      *atomic.Int64 // how long the database takes to give up
}

func (s consumeConflictStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.(store.Transactional).BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return consumeConflictTx{tx, s}, nil
}

type consumeConflictTx struct {
	store.Tx
	s consumeConflictStore
}

func (t consumeConflictTx) RefreshTokens() store.RefreshTokenStore {
	inner := t.Tx.RefreshTokens()
	return consumeConflictTokens{inner, inner.(store.RefreshRetryResponseStore), t.s}
}

type consumeConflictTokens struct {
	store.RefreshTokenStore
	store.RefreshRetryResponseStore
	s consumeConflictStore
}

func (c consumeConflictTokens) Consume(ctx context.Context, id string) (*store.RefreshToken, error) {
	rec, err := c.RefreshTokenStore.Consume(ctx, id)
	if err != nil || c.s.left.Add(-1) < 0 {
		return rec, err
	}
	c.s.met.Add(1)
	time.Sleep(time.Duration(c.s.wait.Load()))
	return nil, fmt.Errorf("deadlock: %w", store.ErrConflict)
}

// TestRefresh_ConflictBeforeCommit pins that a refresh the database gave up in
// favour of another transaction runs again, and that one that never gets
// through answers 503, reports it once and leaves the token usable.
func TestRefresh_ConflictBeforeCommit(t *testing.T) {
	t.Parallel()

	clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
	backing := inmem.New(inmem.WithClock(clock))
	st := consumeConflictStore{Store: backing, left: &atomic.Int32{}, met: &atomic.Int32{}, wait: &atomic.Int64{}}
	capture := newAuditCapture()
	prov := testkit.NewProvider(t, testkit.WithClock(clock),
		testkit.WithOptions(op.WithStore(st), op.WithUserStore(backing.Users()), op.WithAuditLogger(capture.logger())))
	prov.Store = backing
	f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token", clock: clock}
	client, secret := f.confidentialClientFixture(t)
	tip := seedReplayChain(t, f, client.ID, secret, "rt-conflict", "grant-conflict")

	for i, tc := range []struct {
		name     string
		wait     time.Duration
		attempts int32
	}{
		{"conflicts throughout", 0, commitretry.MaxAttempts},
		{"a lock wait that ran out", commitretry.StartLimit + 200*time.Millisecond, 1},
	} {
		st.wait.Store(int64(tc.wait))
		st.met.Store(0)
		st.left.Store(commitretry.MaxAttempts)
		resp := f.post(t, refreshForm(tip, ""), client.ID, secret)
		body := decodeJSON(t, resp)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || body["error"] != "server_error" {
			t.Errorf("%s: %d %v, want 503 server_error", tc.name, resp.StatusCode, body)
		}
		if got := st.met.Load(); got != tc.attempts {
			t.Errorf("%s: attempts = %d, want %d", tc.name, got, tc.attempts)
		}
		if got := countAuditEvents(t, capture, "endpoint.server_error"); got != i+1 {
			t.Errorf("%s: endpoint.server_error recorded %d times in all, want %d", tc.name, got, i+1)
		}
	}

	st.wait.Store(0)
	st.left.Store(commitretry.MaxAttempts - 1)
	rotateRefresh(t, f, client.ID, secret, tip)
	if got := countAuditEvents(t, capture, "endpoint.server_error"); got != 2 {
		t.Errorf("endpoint.server_error recorded %d times after a refresh that got through, want no more", got)
	}
	if got := countAuditEvents(t, capture, "token.refreshed"); got != 3 {
		t.Errorf("token.refreshed recorded %d times for three rotations", got)
	}
}

// retireConflictStore has the database give up a refresh transaction while the
// chain's earlier opaque access token is being revoked.
type retireConflictStore struct {
	store.Store
	left *atomic.Int32
}

func (s retireConflictStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.(store.Transactional).BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return retireConflictTx{tx, s}, nil
}

type retireConflictTx struct {
	store.Tx
	s retireConflictStore
}

func (t retireConflictTx) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return retireConflictTokens{t.Tx.OpaqueAccessTokens(), t.s}
}

type retireConflictTokens struct {
	store.OpaqueAccessTokenStore
	s retireConflictStore
}

func (c retireConflictTokens) RevokeByChain(ctx context.Context, grantID, chainID string) (int, error) {
	if c.s.left.Add(-1) >= 0 {
		return 0, fmt.Errorf("deadlock: %w", store.ErrConflict)
	}
	return c.OpaqueAccessTokenStore.(store.OpaqueAccessTokenChainRevoker).RevokeByChain(ctx, grantID, chainID)
}

// TestRefresh_ConflictLeavesNoEventOfTheLostAttempt pins that what a lost
// attempt reported is dropped with it: the attempt that got through did retire
// the earlier access token.
func TestRefresh_ConflictLeavesNoEventOfTheLostAttempt(t *testing.T) {
	t.Parallel()

	const lost = 2
	clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
	backing := inmem.New(inmem.WithClock(clock))
	st := retireConflictStore{Store: backing, left: &atomic.Int32{}}
	capture := newAuditCapture()
	prov := testkit.NewProvider(t, testkit.WithClock(clock),
		testkit.WithOptions(op.WithStore(st), op.WithUserStore(backing.Users()), op.WithAuditLogger(capture.logger()),
			op.WithAccessTokenFormat(op.AccessTokenFormatOpaque)))
	prov.Store = backing
	f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token", clock: clock}
	client, secret := f.confidentialClientFixture(t)
	prior, tip := seedReplayChainWithAccessToken(t, f, client.ID, secret, "rt-retire", "grant-retire")

	st.left.Store(lost)
	rotateRefresh(t, f, client.ID, secret, tip)
	if left := st.left.Load(); left >= 0 {
		t.Fatalf("revocation was never tried again: %d conflicts left", left)
	}
	if rec, err := backing.OpaqueAccessTokens().Find(context.Background(), prior); err != nil || !rec.Revoked {
		t.Errorf("earlier access token = %+v, %v; want it revoked", rec, err)
	}
	for name, want := range map[string]int{
		"refresh.prior_access_token_revoke_failed": 0,
		"endpoint.server_error":                    0,
		"token.refreshed":                          2,
	} {
		if got := countAuditEvents(t, capture, name); got != want {
			t.Errorf("%s recorded %d times, want %d", name, got, want)
		}
	}
}
