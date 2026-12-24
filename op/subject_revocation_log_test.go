package op_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

var errRefreshStoreDown = errors.New("refresh store down")

// refreshDownStore fails the refresh sweep of one grant, from the first sweep
// on or only once its record is deleted.
type refreshDownStore struct {
	*inmem.Store
	grantID      string
	onlyWhenGone bool
}

func (s refreshDownStore) RefreshTokens() store.RefreshTokenStore {
	in := s.Store.RefreshTokens()
	return refreshDownTokens{in, in.(store.RefreshRetryResponseStore), s}
}

type refreshDownTokens struct {
	store.RefreshTokenStore
	store.RefreshRetryResponseStore
	parent refreshDownStore
}

func (s refreshDownTokens) RevokeByGrant(ctx context.Context, grantID string) error {
	_, err := s.parent.Grants().Find(ctx, grantID)
	if grantID == s.parent.grantID && (!s.parent.onlyWhenGone || errors.Is(err, store.ErrNotFound)) {
		return errRefreshStoreDown
	}
	return s.RefreshTokenStore.RevokeByGrant(ctx, grantID)
}

// TestProvider_RevokeSubject_LogsAnIncompleteGrant pins the only place that
// names a grant whose record was deleted before the store failed.
func TestProvider_RevokeSubject_LogsAnIncompleteGrant(t *testing.T) {
	t.Parallel()
	for name, onlyWhenGone := range map[string]bool{
		"before the record is deleted": false,
		"after the record is deleted":  true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			mem := inmem.New()
			now := time.Now()
			for _, id := range []string{"grant-fails", "grant-works"} {
				if err := mem.Grants().Save(ctx, &store.Grant{
					ID: id, Subject: "alice", ClientID: "client-of-" + id, CreatedAt: now, UpdatedAt: now,
				}); err != nil {
					t.Fatalf("Grants.Save: %v", err)
				}
			}
			var buf bytes.Buffer
			provider, err := op.New(append(
				validBaseOptsWithStore(t, mem),
				op.WithStore(refreshDownStore{mem, "grant-fails", onlyWhenGone}),
				op.WithLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))),
			)...)
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}

			if err := provider.RevokeSubject(ctx, "alice"); !errors.Is(err, errRefreshStoreDown) {
				t.Errorf("RevokeSubject error = %v, want the store's", err)
			}
			_, err = mem.Grants().Find(ctx, "grant-fails")
			if gone := errors.Is(err, store.ErrNotFound); gone != onlyWhenGone {
				t.Errorf("record deleted = %v (err=%v), want %v", gone, err, onlyWhenGone)
			}
			var line struct {
				Level   string `json:"level"`
				GrantID string `json:"grant_id"`
				Error   string `json:"error"`
			}
			if n := strings.Count(buf.String(), "\n"); n != 1 {
				t.Fatalf("ERROR lines = %d, want 1:\n%s", n, buf.String())
			}
			if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
				t.Fatalf("decode the line: %v", err)
			}
			if line.Level != "ERROR" || line.GrantID != "grant-fails" || !strings.Contains(line.Error, errRefreshStoreDown.Error()) {
				t.Errorf("line = %+v, want level ERROR, grant_id grant-fails and the store's error", line)
			}
		})
	}
}
