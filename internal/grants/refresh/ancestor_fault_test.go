package refresh_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// ancestorFaultStore fails the read of every record but the replayed one.
type ancestorFaultStore struct {
	*rootLookupFaultStore
	err error
}

func (s ancestorFaultStore) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	if id != s.rec.ID {
		return nil, s.err
	}
	return s.rootLookupFaultStore.Find(ctx, id)
}

// TestExchange_ReplayLogsAnUnreadableAncestor replays a token whose parent
// record cannot be read. The chain is still revoked from the deepest node, so
// no event says that a cascade failed; the log names the fault.
func TestExchange_ReplayLogsAnUnreadableAncestor(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err   error
		left  bool
		lines int
	}{
		"store fault": {err: errors.New("connection refused"), lines: 1},
		"reclaimed":   {err: store.ErrNotFound},
		"caller left": {err: context.Canceled, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			base, em, _, now := newRootLookupFixture(t, false)
			var log bytes.Buffer
			exc, err := refresh.NewExchanger(refresh.ExchangerConfig{
				Store: ancestorFaultStore{base, tc.err},
				Clock: timex.ClockFunc(func() time.Time { return now }),
				Audit: audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), em),
			})
			if err != nil {
				t.Fatalf("NewExchanger: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.left {
				cancel()
			}
			if _, err := exc.Exchange(ctx, refresh.ExchangeInput{Token: "rt-replayed", ClientID: "client-1"}); !errors.Is(err, refresh.ErrTokenReplayed) {
				t.Fatalf("Exchange = %v, want ErrTokenReplayed", err)
			}
			if base.revokes != 1 || base.revoked != "rt-replayed" {
				t.Errorf("%d cascades from %q, want one from the replayed token", base.revokes, base.revoked)
			}
			for _, ev := range em.snapshot() {
				if ev.Name == "refresh.chain_revoke_failed" {
					t.Errorf("event %+v for a chain that was revoked", ev)
				}
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Fatalf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			if tc.lines == 0 {
				return
			}
			for _, want := range []string{"level=ERROR", "client_id=client-1", "endpoint=token", "failure_stage=refresh_token_lookup", tc.err.Error()} {
				if !strings.Contains(out, want) {
					t.Errorf("log = %q, want %q in it", out, want)
				}
			}
		})
	}
}
