package tokenendpoint

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// cleanupCalls stands in for the stores a clean-up writes to. Like a database
// driver it refuses a call whose context has ended.
type cleanupCalls struct {
	reached []string
	// unbounded counts the calls that could hang for ever.
	unbounded int
	// forgotten counts the calls a shutdown would not wait for.
	forgotten int
	// ends holds the different times the contexts of the calls end at.
	ends []time.Time
	work timex.Detached
	// err answers every call after the first works ones.
	err   error
	works int
}

func (c *cleanupCalls) call(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); !ok {
		c.unbounded++
	} else if !slices.Contains(c.ends, end) {
		c.ends = append(c.ends, end)
	}
	now, cancel := context.WithCancel(ctx)
	cancel()
	if c.work.Wait(now) == nil {
		c.forgotten++
	}
	c.reached = append(c.reached, name)
	if len(c.reached) <= c.works {
		return nil
	}
	return c.err
}

type (
	cleanupCodes struct {
		store.AuthorizationCodeStore
		*cleanupCalls
	}
	cleanupRefreshes struct {
		store.RefreshTokenStore
		*cleanupCalls
	}
	cleanupOpaque struct {
		store.OpaqueAccessTokenStore
		*cleanupCalls
	}
	cleanupGrants struct {
		store.GrantStore
		*cleanupCalls
	}
	cleanupCIBA struct {
		store.CIBARequestStore
		*cleanupCalls
	}
	cleanupDevices struct {
		store.DeviceCodeStore
		*cleanupCalls
	}
)

func (s cleanupCodes) Find(ctx context.Context, id string) (*store.AuthorizationCode, error) {
	return &store.AuthorizationCode{ID: id, GrantID: "grant-1"}, s.call(ctx, "find code")
}

func (s cleanupRefreshes) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	return &store.RefreshToken{ID: id, GrantID: "grant-1"}, s.call(ctx, "find refresh token")
}

func (s cleanupRefreshes) RevokeByGrant(ctx context.Context, _ string) error {
	return s.call(ctx, "revoke by grant")
}

func (s cleanupRefreshes) RevokeChain(ctx context.Context, _ string) error {
	return s.call(ctx, "revoke chain")
}

func (s cleanupOpaque) RevokeByID(ctx context.Context, _ string) error {
	return s.call(ctx, "revoke access token")
}

func (s cleanupOpaque) RevokeByGrant(ctx context.Context, _ string) (int, error) {
	return 0, s.call(ctx, "revoke access tokens")
}

func (s cleanupGrants) Delete(ctx context.Context, _ string) error {
	return s.call(ctx, "delete grant")
}

func (s cleanupCIBA) Consume(ctx context.Context, _ string) (*store.CIBARequest, error) {
	return nil, s.call(ctx, "consume request")
}

func (s cleanupDevices) Consume(ctx context.Context, _ string) (*store.DeviceCode, error) {
	return nil, s.call(ctx, "consume request")
}

func (c *cleanupCalls) deps(log *bytes.Buffer) Deps {
	return Deps{
		Audit:              audit.LogCause(slog.New(slog.NewTextHandler(log, nil)), audit.Discard()),
		Clock:              fixedClock{time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)},
		Codes:              cleanupCodes{nil, c},
		RefreshTokens:      cleanupRefreshes{nil, c},
		OpaqueAccessTokens: cleanupOpaque{nil, c},
		Grants:             cleanupGrants{nil, c},
		CIBARequests:       cleanupCIBA{nil, c},
		DeviceCodes:        cleanupDevices{nil, c},
		RevocationStrategy: store.RevocationStrategyNone,
	}
}

// TestCleanup_OutlivesTheRequest runs every credential clean-up of the endpoint
// for a caller that has hung up. Each one still reaches its stores, on a
// context that ends by itself and in a section a shutdown waits for. Its steps
// share one limit, so a request never holds a connection for the sum of them.
func TestCleanup_OutlivesTheRequest(t *testing.T) {
	t.Parallel()
	replayedCode := authCodeInputs{Code: "code-1", ClientID: "client-1"}
	for name, tc := range map[string]struct {
		run  func(context.Context, Deps)
		want string
	}{
		"replayed code, grant looked up": {func(ctx context.Context, d Deps) { revokeChainForCode(ctx, d, replayedCode, "") }, "find code"},
		"replayed code":                  {func(ctx context.Context, d Deps) { revokeChainForCode(ctx, d, replayedCode, "grant-1") }, "revoke by grant"},
		"replayed refresh token": {func(ctx context.Context, d Deps) {
			(&replayCascade{token: "refresh-1"}).run(ctx, d)
		}, "revoke chain"},
		"deprovisioned grant": {func(ctx context.Context, d Deps) {
			retireDeprovisionedGrant(ctx, d, deprovisionedRedemption{Subject: "user-1", GrantID: "grant-1"})
		}, "revoke by grant"},
		"deprovisioned CIBA request": {func(ctx context.Context, d Deps) {
			retireDeprovisionedCIBARequest(ctx, d, "client-1", "user-1", "request-1")
		}, "consume request"},
		"deprovisioned device code": {func(ctx context.Context, d Deps) {
			retireDeprovisionedDeviceCode(ctx, d, "client-1", "user-1", "device-1")
		}, "consume request"},
		"issuance under a closed grant": {func(ctx context.Context, d Deps) {
			retireRefusedIssuance(ctx, d, issuedUnderGrant{GrantID: "grant-1", RefreshToken: "refresh-1"})
		}, "revoke chain"},
		"prepared credentials": {func(ctx context.Context, d Deps) {
			cleanupPreparedCredentials(ctx, d, "", "refresh-1", false)
		}, "revoke chain"},
		"access token of a failed exchange": {func(ctx context.Context, d Deps) {
			revokeOrphanedOpaqueAccessToken(ctx, d, "grant-1", "access-1")
		}, "revoke access token"},
		"unused poll response": {func(ctx context.Context, d Deps) {
			(preparedPolledResponse{response: successResponse{RefreshToken: "refresh-1"}, grantID: "grant-1", discardOnClean: true}).cleanup(ctx, d)
		}, "delete grant"},
		"failed poll response": {func(ctx context.Context, d Deps) {
			rollbackPolledResponse(ctx, d, polledIssuance{DiscardGrantOnFailure: true}, "grant-1", "", "refresh-1", store.AccessTokenFormatJWT)
		}, "delete grant"},
		"unused grant": {func(ctx context.Context, d Deps) { discardGrant(ctx, d, "grant-1") }, "delete grant"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var log bytes.Buffer
			calls := &cleanupCalls{}
			tc.run(calls.work.Track(ctx), calls.deps(&log))
			if !slices.Contains(calls.reached, tc.want) {
				t.Errorf("store calls = %q, want %q", calls.reached, tc.want)
			}
			if calls.unbounded != 0 {
				t.Errorf("%d store calls had no time limit", calls.unbounded)
			}
			if len(calls.ends) > 1 {
				t.Errorf("the store calls end at %v, want one limit for all", calls.ends)
			}
			if calls.forgotten != 0 {
				t.Errorf("a shutdown would not wait for %d store calls", calls.forgotten)
			}
			if err := calls.work.Wait(ctx); err != nil {
				t.Errorf("Wait after the clean-up = %v, want nil", err)
			}
		})
	}
}

// TestCodeReplay_CallerLeft replays a code for a caller that has hung up. The
// grant is revoked, and each store call that fails writes one line.
func TestCodeReplay_CallerLeft(t *testing.T) {
	t.Parallel()
	cause := errors.New("dial tcp 10.1.2.3:5432: connection refused")
	for name, tc := range map[string]struct {
		err   error
		works int
		want  []string
		lines int
	}{
		"store works": {nil, 0, []string{"find code", "revoke access tokens", "revoke by grant"}, 0},
		"store fault": {cause, 0, []string{"find code"}, 1},
		// The embedder closed its database while the revocation ran.
		"store closed": {sql.ErrConnDone, 1, []string{"find code", "revoke access tokens", "revoke by grant"}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var log bytes.Buffer
			calls := &cleanupCalls{err: tc.err, works: tc.works}
			revokeChainForCode(ctx, calls.deps(&log), authCodeInputs{Code: "code-1", ClientID: "client-1"}, "")
			if !slices.Equal(calls.reached, tc.want) {
				t.Errorf("store calls = %q, want %q", calls.reached, tc.want)
			}
			if got := strings.Count(log.String(), "\n"); got != tc.lines {
				t.Errorf("%d log lines, want %d: %s", got, tc.lines, log.String())
			}
		})
	}
}
