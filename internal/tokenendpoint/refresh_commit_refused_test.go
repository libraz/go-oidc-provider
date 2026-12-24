package tokenendpoint_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// commitRefusedStore has the database refuse every commit of a refresh
// transaction in favour of another one.
type commitRefusedStore struct{ store.Store }

func (s commitRefusedStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.(store.Transactional).BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return commitRefusedTx{tx}, nil
}

type commitRefusedTx struct{ store.Tx }

func (t commitRefusedTx) Commit() error {
	if err := t.Rollback(); err != nil {
		return err
	}
	return fmt.Errorf("serialization failure: %w", store.ErrConflict)
}

// TestRefresh_RefusedCommitIsRetryable pins that a refresh whose commit was
// refused throughout is recorded as retryable: nothing was written, so the
// token is still good.
func TestRefresh_RefusedCommitIsRetryable(t *testing.T) {
	t.Parallel()

	clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
	backing := inmem.New(inmem.WithClock(clock))
	capture := newAuditCapture()
	prov := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(
		op.WithStore(commitRefusedStore{backing}), op.WithUserStore(backing.Users()), op.WithAuditLogger(capture.logger()),
	))
	prov.Store = backing
	f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token", clock: clock}
	client, secret := f.confidentialClientFixture(t)
	f.seedRefreshToken(t, &store.RefreshToken{
		ID: "rt-refused", ClientID: client.ID, Subject: "user-1", GrantID: "grant-refused", Scope: []string{"openid"},
	})

	resp := f.post(t, refreshForm("rt-refused", ""), client.ID, secret)
	body := decodeJSON(t, resp)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || body["error"] != "server_error" {
		t.Errorf("response = %d %v, want 503 server_error", resp.StatusCode, body)
	}
	if extras := auditExtras(t, capture, "endpoint.server_error"); extras["retryable"] != true {
		t.Errorf("extras = %v, want a retryable failure", extras)
	}
	if rec, err := backing.RefreshTokens().Find(t.Context(), "rt-refused"); err != nil || rec.ConsumedAt != nil {
		t.Errorf("token = %+v, %v, want it unspent", rec, err)
	}
}
