package jar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// jtiKey returns a fresh ES256 keypair plus a single-key JWKS that
// verifies signatures from it. The helper lets a single test sign
// multiple distinct request objects with the same key so the
// staticResolver can serve all of them through one keyset.
func jtiKey(t *testing.T, kid string) (*ecdsa.PrivateKey, *josev4.JSONWebKeySet) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := josev4.JSONWebKey{
		Key:       &priv.PublicKey,
		KeyID:     kid,
		Algorithm: string(josev4.ES256),
		Use:       "sig",
	}
	return priv, &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{pub}}
}

// TestVerify_RejectsMissingJTI pins the RFC 9101 §10.8 default: a
// request object that omits "jti" is rejected when the verifier was
// constructed with a non-nil JTIs store and AllowMissingJTI is left
// unset. The case mirrors the runtime configuration the op layer
// produces from store.ConsumedJTIs().
func TestVerify_RejectsMissingJTI(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	priv, keys := jtiKey(t, testKID)
	c := happyClaims(now)
	c["nbf"] = now.Unix()
	delete(c, "jti")
	raw := signClaims(t, priv, testKID, c, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    fakeClock{now: now},
		JTIs:     inmem.New(inmem.WithClock(fakeClock{now: now})).ConsumedJTIs(),
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	_, gotErr := v.Verify(context.Background(), raw, testClientID, newClient())
	if !errors.Is(gotErr, jar.ErrJTIMissing) {
		t.Fatalf("err=%v want ErrJTIMissing", gotErr)
	}
}

// TestVerify_RejectsReplayedJTI asserts the §10.8 floor: a second
// Verify with the same jti returns ErrJTIReplayed even when every
// other claim is fresh.
func TestVerify_RejectsReplayedJTI(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	jtis := inmem.New(inmem.WithClock(fakeClock{now: now})).ConsumedJTIs()
	priv, keys := jtiKey(t, testKID)

	c1 := happyClaims(now)
	c1["nbf"] = now.Unix()
	c1["jti"] = "shared-jti-001"
	raw1 := signClaims(t, priv, testKID, c1, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    fakeClock{now: now},
		JTIs:     jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.Verify(context.Background(), raw1, testClientID, newClient()); err != nil {
		t.Fatalf("first Verify must succeed: %v", err)
	}

	// Replay the same payload byte-equal: the consumed-jti gate must
	// flag it.
	if _, err := v.Verify(context.Background(), raw1, testClientID, newClient()); !errors.Is(err, jar.ErrJTIReplayed) {
		t.Fatalf("err=%v want ErrJTIReplayed (byte-equal replay)", err)
	}

	// A freshly minted second object that re-uses the same jti also
	// must fail; the signature differs but the gate fires regardless.
	c2 := happyClaims(now)
	c2["nbf"] = now.Unix()
	c2["jti"] = "shared-jti-001"
	c2["state"] = "second"
	raw2 := signClaims(t, priv, testKID, c2, josev4.ES256)
	if _, err := v.Verify(context.Background(), raw2, testClientID, newClient()); !errors.Is(err, jar.ErrJTIReplayed) {
		t.Fatalf("err=%v want ErrJTIReplayed (re-used jti)", err)
	}
}

// TestVerify_AllowsDistinctJTIs is the positive companion to
// [TestVerify_RejectsReplayedJTI]: two objects whose jti differs go
// through, even when the rest of the claim bag is identical.
func TestVerify_AllowsDistinctJTIs(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	jtis := inmem.New(inmem.WithClock(fakeClock{now: now})).ConsumedJTIs()
	priv, keys := jtiKey(t, testKID)

	c1 := happyClaims(now)
	c1["nbf"] = now.Unix()
	c1["jti"] = "distinct-jti-A"
	raw1 := signClaims(t, priv, testKID, c1, josev4.ES256)

	c2 := happyClaims(now)
	c2["nbf"] = now.Unix()
	c2["jti"] = "distinct-jti-B"
	raw2 := signClaims(t, priv, testKID, c2, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    fakeClock{now: now},
		JTIs:     jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw1, testClientID, newClient()); err != nil {
		t.Fatalf("Verify(A): %v", err)
	}
	if _, err := v.Verify(context.Background(), raw2, testClientID, newClient()); err != nil {
		t.Fatalf("Verify(B): %v", err)
	}
}

// TestVerify_ScopesJTIPerClient asserts the namespace separation in
// the consumed-jti key. Two different clients minting the same jti
// value MUST NOT collide — the gate includes the client_id in the
// replay-store key, so the second client's request object passes despite sharing the
// literal jti string with the first.
func TestVerify_ScopesJTIPerClient(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	jtis := inmem.New(inmem.WithClock(fakeClock{now: now})).ConsumedJTIs()
	priv, keys := jtiKey(t, testKID)

	const otherClientID = "rp-other"

	c1 := happyClaims(now)
	c1["nbf"] = now.Unix()
	c1["jti"] = "shared"
	raw1 := signClaims(t, priv, testKID, c1, josev4.ES256)

	c2 := happyClaims(now)
	c2["nbf"] = now.Unix()
	c2["jti"] = "shared"
	c2["iss"] = otherClientID
	c2["client_id"] = otherClientID
	raw2 := signClaims(t, priv, testKID, c2, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    fakeClock{now: now},
		JTIs:     jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw1, testClientID, newClient()); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	other := newClient()
	other.ID = otherClientID
	if _, err := v.Verify(context.Background(), raw2, otherClientID, other); err != nil {
		t.Fatalf("second client must not collide on shared jti: %v", err)
	}
}

func TestVerify_ScopesJTIPerEndpointUse(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	jtis := inmem.New(inmem.WithClock(fakeClock{now: now})).ConsumedJTIs()
	priv, keys := jtiKey(t, testKID)

	c := happyClaims(now)
	c["nbf"] = now.Unix()
	c["jti"] = "shared-across-endpoints"
	raw := signClaims(t, priv, testKID, c, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    fakeClock{now: now},
		JTIs:     jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Fatalf("authorize Verify: %v", err)
	}
	if _, err := v.VerifyCIBA(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Fatalf("CIBA VerifyCIBA must not collide with authorize jti: %v", err)
	}
	if _, err := v.VerifyCIBA(context.Background(), raw, testClientID, newClient()); !errors.Is(err, jar.ErrJTIReplayed) {
		t.Fatalf("err=%v want ErrJTIReplayed for second CIBA use", err)
	}
}

func TestVerify_JTIReplayTTLHasMaxAgeAndSkewFloor(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	jtis := &captureJTIStore{}
	priv, keys := jtiKey(t, testKID)
	c := happyClaims(now)
	c["nbf"] = now.Unix()
	c["jti"] = "short-exp"
	c["exp"] = now.Add(time.Second).Unix()
	raw := signClaims(t, priv, testKID, c, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:        testIssuer,
		Resolver:      &staticResolver{keys: keys},
		Clock:         fakeClock{now: now},
		MaxAge:        2 * time.Minute,
		MaxFutureSkew: 5 * time.Second,
		JTIs:          jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := now.Add(2*time.Minute + 5*time.Second)
	if !jtis.expiresAt.Equal(want) {
		t.Fatalf("jti expiresAt=%s want %s", jtis.expiresAt, want)
	}
}

// TestVerify_JTIReplayTTLClampedToConfiguredCeiling pins the upper bound on
// consumed-jti retention. Without a cap the request object's own "exp" — a
// client-chosen value — decides how long the OP keeps the replay marker, so a
// single RP could grow the consumed-jti table by one indefinitely retained row
// per authorization request. The clamp is unconditional: it holds on a
// deployment that enables no profile, and therefore leaves MaxLifetime unset,
// which is exactly where a far-future "exp" is otherwise admitted. Both
// endpoint scopes are driven because they share one retention decision.
func TestVerify_JTIReplayTTLClampedToConfiguredCeiling(t *testing.T) {
	t.Parallel()

	const century = 100 * 365 * 24 * time.Hour
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const (
		maxAge = 2 * time.Minute
		skew   = 5 * time.Second
	)

	cases := []struct {
		name   string
		verify func(*jar.Verifier, string) error
	}{
		{
			name: "authorize",
			verify: func(v *jar.Verifier, raw string) error {
				_, err := v.Verify(context.Background(), raw, testClientID, newClient())
				return err
			},
		},
		{
			name: "ciba",
			verify: func(v *jar.Verifier, raw string) error {
				_, err := v.VerifyCIBA(context.Background(), raw, testClientID, newClient())
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			jtis := &captureJTIStore{}
			priv, keys := jtiKey(t, testKID)
			c := happyClaims(now)
			c["nbf"] = now.Unix()
			c["jti"] = "far-future-exp"
			c["exp"] = now.Add(century).Unix()
			raw := signClaims(t, priv, testKID, c, josev4.ES256)

			v, err := jar.NewVerifier(jar.VerifierConfig{
				Issuer:        testIssuer,
				Resolver:      &staticResolver{keys: keys},
				Clock:         fakeClock{now: now},
				MaxAge:        maxAge,
				MaxFutureSkew: skew,
				JTIs:          jtis,
			})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			if err := tc.verify(v, raw); err != nil {
				t.Fatalf("verify: %v", err)
			}
			want := now.Add(maxAge + 2*skew)
			if !jtis.expiresAt.Equal(want) {
				t.Fatalf("jti expiresAt=%s want %s (client exp must not set retention)", jtis.expiresAt, want)
			}
		})
	}
}

// TestVerify_JTIReplayTTLKeepsExpWithinConfiguredLifetime is the companion to
// [TestVerify_JTIReplayTTLClampedToConfiguredCeiling]: where a positive
// MaxLifetime widens the window a request object may live in, retention
// follows the object's "exp" for its full admitted span. The ceiling bounds
// retention by the verifier's own configuration; it does not shorten a
// legitimately long-lived object's marker.
func TestVerify_JTIReplayTTLKeepsExpWithinConfiguredLifetime(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const (
		maxAge      = 10 * time.Minute
		maxLifetime = 60 * time.Minute
		skew        = 5 * time.Second
		expIn       = 59 * time.Minute
	)

	jtis := &captureJTIStore{}
	priv, keys := jtiKey(t, testKID)
	c := happyClaims(now)
	c["nbf"] = now.Unix()
	c["jti"] = "long-lived-exp"
	c["exp"] = now.Add(expIn).Unix()
	raw := signClaims(t, priv, testKID, c, josev4.ES256)

	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:        testIssuer,
		Resolver:      &staticResolver{keys: keys},
		Clock:         fakeClock{now: now},
		MaxAge:        maxAge,
		MaxFutureSkew: skew,
		MaxLifetime:   maxLifetime,
		JTIs:          jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := now.Add(expIn + skew)
	if !jtis.expiresAt.Equal(want) {
		t.Fatalf("jti expiresAt=%s want %s", jtis.expiresAt, want)
	}
}

// TestNewVerifier_RequiresJTIStoreOrOptOut asserts the construction-
// time guard: a JAR verifier built without a JTIs store and without
// AllowMissingJTI fails fast at startup.
func TestNewVerifier_RequiresJTIStoreOrOptOut(t *testing.T) {
	t.Parallel()
	_, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{},
	})
	if err == nil {
		t.Fatal("expected NewVerifier to reject missing JTIs store")
	}
}

type captureJTIStore struct {
	key       string
	expiresAt time.Time
}

func (s *captureJTIStore) Mark(_ context.Context, key string, expiresAt time.Time) error {
	if s.key == key {
		return store.ErrAlreadyConsumed
	}
	s.key = key
	s.expiresAt = expiresAt
	return nil
}

func (s *captureJTIStore) Has(_ context.Context, key string) (bool, error) {
	return s.key == key, nil
}

// steppingClock is a clock a test advances by assigning now.
type steppingClock struct{ now time.Time }

func (c *steppingClock) Now() time.Time { return c.now }

// TestVerify_IATlessObjectCannotOutliveItsReplayMarker pins that a
// request object without "iat", verified with no MaxLifetime, is never
// acceptable after its consumed-jti marker has expired. An exp beyond
// the max-age window is refused outright; one inside it stays refused as
// a replay for as long as it remains otherwise valid.
func TestVerify_IATlessObjectCannotOutliveItsReplayMarker(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	clock := &steppingClock{now: start}
	jtis := inmem.New(inmem.WithClock(clock)).ConsumedJTIs()
	priv, keys := jtiKey(t, testKID)
	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    clock,
		JTIs:     jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	iatless := func(jti string, exp time.Time) string {
		c := happyClaims(start)
		delete(c, "iat")
		c["jti"] = jti
		c["exp"] = exp.Unix()
		return signClaims(t, priv, testKID, c, josev4.ES256)
	}

	farFuture := iatless("iatless-far", start.Add(24*time.Hour))
	if _, err := v.Verify(context.Background(), farFuture, testClientID, newClient()); !errors.Is(err, jar.ErrExpired) {
		t.Fatalf("iat-less object with exp beyond the max-age window: err=%v want ErrExpired", err)
	}

	exp := start.Add(jar.DefaultMaxAge)
	raw := iatless("iatless-bounded", exp)
	if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	clock.now = exp.Add(-time.Second)
	if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); !errors.Is(err, jar.ErrJTIReplayed) {
		t.Fatalf("replay one second before exp: err=%v want ErrJTIReplayed", err)
	}
}

// TestVerify_JTIReplayKeyEscapesClientIDSeparator pins that a ':' in the
// client id cannot shift the client/jti boundary of the replay key: client
// "rp:a" with jti "b" and client "rp" with jti "a:b" are distinct objects.
func TestVerify_JTIReplayKeyEscapesClientIDSeparator(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	jtis := inmem.New(inmem.WithClock(fakeClock{now: now})).ConsumedJTIs()
	priv, keys := jtiKey(t, testKID)
	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:   testIssuer,
		Resolver: &staticResolver{keys: keys},
		Clock:    fakeClock{now: now},
		JTIs:     jtis,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	for _, tc := range []struct{ clientID, jti string }{
		{"rp:a", "b"},
		{"rp", "a:b"},
		{"rp%3Aa", "b"},
	} {
		c := happyClaims(now)
		c["nbf"] = now.Unix()
		c["iss"] = tc.clientID
		c["client_id"] = tc.clientID
		c["jti"] = tc.jti
		raw := signClaims(t, priv, testKID, c, josev4.ES256)
		client := newClient()
		client.ID = tc.clientID
		if _, err := v.Verify(context.Background(), raw, tc.clientID, client); err != nil {
			t.Fatalf("client %q jti %q: %v", tc.clientID, tc.jti, err)
		}
	}
}
