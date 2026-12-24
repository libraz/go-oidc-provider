package registrationendpoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

type answeringInitialTokens struct {
	store.InitialAccessTokenStore

	rec *store.InitialAccessToken
}

func (s answeringInitialTokens) GetByHash(context.Context, string) (*store.InitialAccessToken, error) {
	return s.rec, nil
}

// TestVerifyIAT_ComparesTheStoredDigest: the record a store returns is good for
// the presented token only when it holds that token's digest.
func TestVerifyIAT_ComparesTheStoredDigest(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const bearer = "initial-access-token-fixture"
	record := func(digest string) *store.InitialAccessToken {
		return &store.InitialAccessToken{ID: "iat-1", HashedValue: digest, MaxUses: 1, ExpiresAt: now.Add(time.Hour)}
	}
	for _, tc := range []struct {
		name string
		rec  *store.InitialAccessToken
		ok   bool
	}{
		{"its own record", record(patterns.Digest(bearer)), true},
		{"the record of another token", record(patterns.Digest("another")), false},
		{"a record without a digest", record(""), false},
		{"no record and no error", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/register", http.NoBody)
			r.Header.Set("Authorization", "Bearer "+bearer)
			w := httptest.NewRecorder()
			ver, ok := verifyIAT(t.Context(), w, r, Deps{
				Issuer:              "https://op.example",
				InitialAccessTokens: answeringInitialTokens{rec: tc.rec},
				Clock:               timex.ClockFunc(func() time.Time { return now }),
			})
			if ok != tc.ok || (ver.Token != nil) != tc.ok {
				t.Fatalf("verified = %v, token = %+v, want %v", ok, ver.Token, tc.ok)
			}
			if !ok && w.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", w.Code)
			}
		})
	}
}
