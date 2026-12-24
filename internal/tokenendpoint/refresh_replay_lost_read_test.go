package tokenendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// lostReadStore fails the first refresh token reads after a transaction that
// settles while armed holds how many.
type lostReadStore struct {
	store.Store
	armed, due *atomic.Int32
}

func (s lostReadStore) RefreshTokens() store.RefreshTokenStore {
	return lostReadRefreshes{
		cascadeFaultRefreshStore: cascadeFaultRefreshStore{RefreshTokenStore: s.Store.RefreshTokens(), failRevokeChain: &atomic.Bool{}},
		due:                      s.due,
	}
}

func (s lostReadStore) BeginTx(ctx context.Context) (store.Tx, error) {
	inner, err := s.Store.(store.Transactional).BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return lostReadTx{Tx: inner, s: s}, nil
}

type lostReadTx struct {
	store.Tx
	s lostReadStore
}

func (t lostReadTx) Commit() error {
	t.s.due.Store(t.s.armed.Swap(0))
	return t.Tx.Commit()
}

type lostReadRefreshes struct {
	cascadeFaultRefreshStore
	due *atomic.Int32
}

func (s lostReadRefreshes) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	if s.due.Add(-1) >= 0 {
		return nil, errors.New("connection reset")
	}
	return s.cascadeFaultRefreshStore.Find(ctx, id)
}

// TestRefresh_ReplayFindsTheGrantAfterALostRead replays a rotated token whose
// first read after the detection fails. The chain is revoked from the second
// read, and the access tokens of the grant must go with it.
func TestRefresh_ReplayFindsTheGrantAfterALostRead(t *testing.T) {
	t.Parallel()

	for name, format := range map[string]op.AccessTokenFormat{"opaque": op.AccessTokenFormatOpaque, "jwt": op.AccessTokenFormatJWT} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cur := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
			backing := inmem.New(inmem.WithClock(movableClock{cur: &cur}))
			lost := lostReadStore{Store: backing, armed: &atomic.Int32{}, due: &atomic.Int32{}}
			var log bytes.Buffer
			prov := testkit.NewProvider(t, testkit.WithClock(movableClock{cur: &cur}), testkit.WithOptions(
				op.WithStore(lost), op.WithUserStore(backing.Users()), op.WithFeature(feature.Introspect),
				op.WithAccessTokenFormat(format), op.WithLogger(slog.New(slog.NewTextHandler(&log, nil))),
			))
			prov.Store = backing
			f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token", clock: fixedClock{now: cur}}
			client, secret := f.confidentialClientFixture(t)

			accessToken, tip := seedReplayChainWithAccessToken(t, f, client.ID, secret, "rt-lost-read", "grant-lost-read")
			if !introspectActive(t, f, client.ID, secret, accessToken) {
				t.Fatal("the access token is not active before the replay")
			}
			cur = cur.Add(2 * time.Minute)
			lost.armed.Store(1)
			assertRefreshRefused(t, f, client.ID, secret, "rt-lost-read", "replay")
			if n := lost.due.Load(); n >= 0 {
				t.Fatalf("the read after the replay did not fail (%d left)", n)
			}
			if introspectActive(t, f, client.ID, secret, accessToken) {
				t.Error("the access token of the replayed grant is still active")
			}
			assertRefreshRefused(t, f, client.ID, secret, tip, "successor")

			var lines []string
			for line := range strings.Lines(log.String()) {
				if strings.Contains(line, "connection reset") {
					lines = append(lines, line)
				}
			}
			if len(lines) != 1 {
				t.Fatalf("%d lines name the fault, want 1: %q", len(lines), lines)
			}
			for _, want := range []string{"level=ERROR", "client_id=" + client.ID, "endpoint=token", "failure_stage=refresh_token_lookup"} {
				if !strings.Contains(lines[0], want) {
					t.Errorf("line = %q, want %q in it", lines[0], want)
				}
			}
		})
	}
}
