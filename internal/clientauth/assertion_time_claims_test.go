package clientauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestPrivateKeyJWTVerifier_TimeClaims pins how the verifier reads exp,
// nbf and iat: the skew tolerance applies to the lifetime ceiling as it
// does to every other comparison, and a NumericDate may carry a fraction
// (RFC 7519 §2).
func TestPrivateKeyJWTVerifier_TimeClaims(t *testing.T) {
	t.Parallel()

	const (
		clientID = "rp-time-claims"
		keyID    = "rp-time-claims-key"
		tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	st := inmem.New(inmem.WithClock(fixedClock{now: now}))
	registerAssertionClient(t, st, clientID, keyID, &key.PublicKey)
	resolver, err := clientauth.NewStoreJWKSResolver(st.Clients())
	if err != nil {
		t.Fatalf("NewStoreJWKSResolver: %v", err)
	}
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: resolver,
		JTIStore: st.ConsumedJTIs(),
		Audience: tokenAud,
		Clock:    fixedClock{now: now}.Now,
	}

	unix := func(d time.Duration) int64 { return now.Add(d).Unix() }
	cases := []struct {
		name   string
		mutate func(map[string]any)
		ok     bool
	}{
		{"five minute lifetime on a clock 30s ahead", func(c map[string]any) {
			c["iat"], c["exp"] = unix(30*time.Second), unix(5*time.Minute+30*time.Second)
		}, true},
		{"exp at the ceiling plus leeway", func(c map[string]any) { c["exp"] = unix(6 * time.Minute) }, true},
		{"exp past the ceiling plus leeway", func(c map[string]any) { c["exp"] = unix(6*time.Minute + time.Second) }, false},
		{"fractional dates", func(c map[string]any) {
			c["iat"] = json.RawMessage(`1777204799.25`)
			c["nbf"] = json.RawMessage(`1777204799.25`)
			c["exp"] = json.RawMessage(`1777204860.75`)
		}, true},
		{"exponent notation", func(c map[string]any) { c["exp"] = json.RawMessage(`1.77720486e9`) }, true},
		{"exp within leeway of now", func(c map[string]any) { c["exp"] = unix(-59 * time.Second) }, true},
		{"exp a full leeway ago", func(c map[string]any) { c["exp"] = unix(-60 * time.Second) }, false},
		{"exp missing", func(c map[string]any) { delete(c, "exp") }, false},
		{"exp as a string", func(c map[string]any) { c["exp"] = "1777204860" }, false},
		{"exp beyond any calendar date", func(c map[string]any) { c["exp"] = json.RawMessage(`9223372036854775807`) }, false},
		{"nbf beyond any calendar date", func(c map[string]any) { c["nbf"] = json.RawMessage(`9223372036854775807`) }, false},
		{"iat past the leeway", func(c map[string]any) { c["iat"] = unix(61 * time.Second) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			claims := map[string]any{
				"iss": clientID, "sub": clientID, "aud": tokenAud,
				"jti": tc.name, "iat": unix(0), "exp": unix(time.Minute),
			}
			tc.mutate(claims)
			err := v.Verify(context.Background(), clientID, signAssertion(t, key, keyID, claims))
			if tc.ok && err != nil {
				t.Errorf("assertion refused: %v", err)
			}
			if !tc.ok && !errors.Is(err, clientauth.ErrAssertionMalformed) {
				t.Errorf("err=%v, want ErrAssertionMalformed", err)
			}
		})
	}
}
