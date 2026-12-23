package jar_test

import (
	"errors"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestVerify_ReplayMarkerOutlivesTheObject replays an object in the last
// second it is valid, against a replay store whose clock is ahead of the OP's.
func TestVerify_ReplayMarkerOutlivesTheObject(t *testing.T) {
	t.Parallel()
	const (
		skew   = jar.DefaultMaxFutureSkew
		window = 60 * time.Minute
		absent = time.Duration(-1)
	)
	start := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		maxLifetime   time.Duration
		nbf, iat, exp time.Duration // from start
		last          time.Duration // the last second the object is valid
	}{
		{"exp from an nbf of now", window, 0, absent, window, window - time.Second},
		{"exp from an nbf ahead", window, skew, absent, window + skew, window + skew - time.Second},
		{"iat ahead, exp never reached", 0, 0, skew, 24 * time.Hour, window + skew - time.Second},
		{"neither ahead", 0, 0, absent, window, window - time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opClock, storeClock := &steppingClock{now: start}, &steppingClock{now: start}
			priv, keys := jtiKey(t, testKID)
			v, err := jar.NewVerifier(jar.VerifierConfig{
				Issuer:      testIssuer,
				Resolver:    &staticResolver{keys: keys},
				Clock:       opClock,
				JTIs:        inmem.New(inmem.WithClock(storeClock)).ConsumedJTIs(),
				MaxAge:      window,
				MaxLifetime: tc.maxLifetime,
			})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			c := happyClaims(start)
			delete(c, "iat")
			if tc.iat != absent {
				c["iat"] = start.Add(tc.iat).Unix()
			}
			c["jti"], c["nbf"], c["exp"] = "margin", start.Add(tc.nbf).Unix(), start.Add(tc.exp).Unix()
			raw := signClaims(t, priv, testKID, c, josev4.ES256)
			if _, err := v.Verify(t.Context(), raw, testClientID, newClient()); err != nil {
				t.Fatalf("first use: %v", err)
			}
			opClock.now = start.Add(tc.last)
			storeClock.now = opClock.now.Add(skew)
			if _, err := v.Verify(t.Context(), raw, testClientID, newClient()); !errors.Is(err, jar.ErrJTIReplayed) {
				t.Errorf("second use = %v, want ErrJTIReplayed", err)
			}
		})
	}
}
