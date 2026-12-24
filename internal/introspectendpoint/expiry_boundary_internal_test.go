package introspectendpoint

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// staleRefreshTokens and staleOpaqueTokens hand back a row the reference
// store would already have withheld, as a backend that leaves expiry to
// its caller does.
type staleRefreshTokens struct {
	store.RefreshTokenStore
	rec *store.RefreshToken
}

func (s staleRefreshTokens) Find(context.Context, string) (*store.RefreshToken, error) {
	return s.rec, nil
}

type staleOpaqueTokens struct {
	store.OpaqueAccessTokenStore
	rec *store.OpaqueAccessToken
}

func (s staleOpaqueTokens) Find(context.Context, string) (*store.OpaqueAccessToken, error) {
	return s.rec, nil
}

// TestResolveOpaque_ExpiryBoundary pins that a stored token is inactive
// from its expiry instant on, and that a row without an expiry is
// inactive rather than unlimited.
func TestResolveOpaque_ExpiryBoundary(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	st := inmem.New(inmem.WithClock(fixedTestClock{now: now}))
	if err := st.RegisterClient(ctx, &store.Client{ID: "rp", TokenEndpointAuthMethod: "client_secret_basic"}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	for _, tc := range []struct {
		name    string
		expires time.Time
		active  bool
	}{
		{"one nanosecond left", now.Add(time.Nanosecond), true},
		{"expiry instant", now, false},
		{"no expiry", time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			refresh := Deps{
				Clients: st.Clients(),
				Clock:   fixedTestClock{now: now},
				RefreshTokens: staleRefreshTokens{st.RefreshTokens(), &store.RefreshToken{
					ID: "rt", ClientID: "rp", Subject: "user-1", SubjectPublic: true,
					Origin: store.RefreshOriginCustomGrant, Scope: []string{"api"}, ExpiresAt: tc.expires, CreatedAt: now.Add(-time.Hour),
				}},
			}
			opaque := Deps{
				Clients: st.Clients(),
				Clock:   fixedTestClock{now: now},
				OpaqueAccessTokens: staleOpaqueTokens{st.OpaqueAccessTokens(), &store.OpaqueAccessToken{
					ID: "at", ClientID: "rp", Subject: "user-1",
					ExpiresAt: tc.expires, IssuedAt: now.Add(-time.Hour),
				}},
			}
			for kind, deps := range map[string]Deps{"refresh token": refresh, "opaque access token": opaque} {
				got, ok := resolveOpaque(ctx, deps, &store.Client{ID: "rp", Scopes: []string{"api"}}, "presented")
				if ok != tc.active || got.Active != tc.active {
					t.Errorf("%s: active=%v ok=%v want %v", kind, got.Active, ok, tc.active)
				}
				if tc.active && got.Exp != tc.expires.Unix() {
					t.Errorf("%s: exp=%d want %d", kind, got.Exp, tc.expires.Unix())
				}
			}
		})
	}
}
