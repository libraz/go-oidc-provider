package jar_test

import (
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jar"
)

// TestVerify_MeasuresLifetimeFromNbf pins that a bounded lifetime runs from
// "nbf" to "exp", wherever "now" lies between them.
func TestVerify_MeasuresLifetimeFromNbf(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		nbf, exp time.Duration // from now
		want     error
	}{
		{"60 minutes from now", 0, 60 * time.Minute, nil},
		{"60 minutes, half of them past", -30 * time.Minute, 30 * time.Minute, nil},
		{"60 minutes by a client clock 10 seconds ahead", 10 * time.Second, 60*time.Minute + 10*time.Second, nil},
		{"one second over, half of it past", -30 * time.Minute, 30*time.Minute + time.Second, jar.ErrExpired},
		{"nearly two hours around now", -59 * time.Minute, 59 * time.Minute, jar.ErrExpired},
		{"one second over by a client clock ahead", 10 * time.Second, 60*time.Minute + 11*time.Second, jar.ErrExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := happyClaims(now)
			c["nbf"], c["exp"] = now.Add(tc.nbf).Unix(), now.Add(tc.exp).Unix()
			raw, keys := makeRequestObject(t, c)
			_, err := newStrictTestVerifier(t, now, keys).Verify(t.Context(), raw, testClientID, newClient())
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
