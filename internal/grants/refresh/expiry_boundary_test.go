package refresh_test

import (
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

// TestExchange_TokenIsExpiredAtItsExpiryInstant pins the exclusive bound every
// other credential applies, on the rotating, non-rotating and grace paths.
func TestExchange_TokenIsExpiredAtItsExpiryInstant(t *testing.T) {
	t.Parallel()
	const ttl = 60 * time.Second
	paths := []struct {
		name             string
		rotationDisabled bool
		consumeFirst     bool
	}{
		{name: "rotating"},
		{name: "rotation disabled", rotationDisabled: true},
		{name: "grace", consumeFirst: true},
	}
	bounds := []struct {
		name    string
		age     time.Duration
		wantErr error
	}{
		{"just before", ttl - time.Nanosecond, nil},
		{"at expiry", ttl, refresh.ErrTokenExpired},
	}
	for _, p := range paths {
		for _, b := range bounds {
			t.Run(p.name+"/"+b.name, func(t *testing.T) {
				t.Parallel()
				issued := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
				cur := issued
				clock := timex.ClockFunc(func() time.Time { return cur })
				st := newAlwaysAliveRefreshStoreWithClock(clock)
				iss, err := refresh.NewIssuer(refresh.IssuerConfig{Store: st, Clock: clock, TTL: ttl})
				if err != nil {
					t.Fatalf("NewIssuer: %v", err)
				}
				exc, err := refresh.NewExchanger(refresh.ExchangerConfig{
					Store: st, Clock: clock, GraceTTL: ttl, RotationDisabled: p.rotationDisabled,
				})
				if err != nil {
					t.Fatalf("NewExchanger: %v", err)
				}
				tok, err := iss.Issue(t.Context(), goodIssue())
				if err != nil {
					t.Fatalf("Issue: %v", err)
				}
				in := refresh.ExchangeInput{Token: tok, ClientID: "client-1"}
				if p.consumeFirst {
					cur = issued.Add(ttl / 2)
					if _, err := exc.Exchange(t.Context(), in); err != nil {
						t.Fatalf("first Exchange: %v", err)
					}
				}
				cur = issued.Add(b.age)
				got, err := exc.Exchange(t.Context(), in)
				if !errors.Is(err, b.wantErr) {
					t.Fatalf("err=%v want %v", err, b.wantErr)
				}
				if err == nil && got.InGrace != p.consumeFirst {
					t.Fatalf("InGrace=%v want %v", got.InGrace, p.consumeFirst)
				}
			})
		}
	}
}
