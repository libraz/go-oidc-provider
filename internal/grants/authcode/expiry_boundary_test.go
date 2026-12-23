package authcode_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/grants/authcode"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

// TestExchange_CodeIsExpiredAtItsExpiryInstant pins the exclusive bound every
// other credential applies: a code is live strictly before ExpiresAt.
func TestExchange_CodeIsExpiredAtItsExpiryInstant(t *testing.T) {
	t.Parallel()
	const ttl = 60 * time.Second
	for _, tc := range []struct {
		name    string
		age     time.Duration
		wantErr error
	}{
		{"just before", ttl - time.Nanosecond, nil},
		{"at expiry", ttl, authcode.ErrCodeExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cur := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
			clock := timex.ClockFunc(func() time.Time { return cur })
			st := newAlwaysAliveCodeStore()
			iss, err := authcode.NewIssuer(authcode.IssuerConfig{Store: st, Clock: clock, TTL: ttl})
			if err != nil {
				t.Fatalf("NewIssuer: %v", err)
			}
			exc, err := authcode.NewExchanger(authcode.ExchangerConfig{Store: st, Clock: clock})
			if err != nil {
				t.Fatalf("NewExchanger: %v", err)
			}
			verifier := strings.Repeat("a", 64)
			code, err := iss.Issue(t.Context(), goodInput(verifier))
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			cur = cur.Add(tc.age)
			_, err = exc.Exchange(t.Context(), authcode.ExchangeInput{
				Code: code, ClientID: "client-1", RedirectURI: "https://rp.example.com/cb", CodeVerifier: verifier,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
		})
	}
}
