package assertiongrant_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestVerify_AllowedAlgs pins that an assertion signed outside the configured
// algorithm set is refused under both profiles, and that an empty set leaves
// the project allow-list in force.
func TestVerify_AllowedAlgs(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecKey := newKey(t)
	jwks, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{
		{Key: &rsaKey.PublicKey, KeyID: "rsa", Use: "sig"},
		{Key: &ecKey.PublicKey, KeyID: "ec", Use: "sig"},
	}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	newVerifier := func(t *testing.T, allowed []jose.Algorithm) *assertiongrant.Verifier {
		t.Helper()
		clock := fixedClock{testNow}
		v, err := assertiongrant.New(assertiongrant.Config{
			Issuers: []assertiongrant.Issuer{
				{Issuer: plainIss, JWKS: jwks, Profile: assertiongrant.ProfileJWT},
				{Issuer: jagIss, JWKS: jwks, Profile: assertiongrant.ProfileIDJAG},
			},
			KeySource:   rpjwks.New(rpjwks.Config{Clock: clock}),
			JTIs:        inmem.New(inmem.WithClock(clock)).ConsumedJTIs(),
			Clock:       clock,
			OPIssuer:    opIssuer,
			AllowedAlgs: allowed,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return v
	}
	unrestricted := newVerifier(t, nil)
	restricted := newVerifier(t, []jose.Algorithm{jose.AlgPS256, jose.AlgES256, jose.AlgEdDSA})

	for _, profile := range []assertiongrant.Profile{assertiongrant.ProfileJWT, assertiongrant.ProfileIDJAG} {
		for _, tc := range []struct {
			alg    josev4.SignatureAlgorithm
			key    any
			kid    string
			refuse bool
		}{
			{josev4.RS256, rsaKey, "rsa", true},
			{josev4.PS256, rsaKey, "rsa", false},
			{josev4.ES256, ecKey, "ec", false},
		} {
			t.Run(profile.String()+" "+string(tc.alg), func(t *testing.T) {
				t.Parallel()
				a := baseAssertion(profile, ecKey)
				a.alg, a.key, a.kid = tc.alg, tc.key, tc.kid
				raw := sign(t, a)
				if _, err := unrestricted.Verify(t.Context(), raw, baseClient()); err != nil {
					t.Errorf("no restriction: %v", err)
				}
				_, err := restricted.Verify(t.Context(), raw, baseClient())
				if !tc.refuse {
					if err != nil {
						t.Errorf("allowed alg: %v", err)
					}
					return
				}
				if got := reasonOf(err); got != assertiongrant.ReasonParse || !errors.Is(err, jose.ErrAlgorithmNotAllowed) {
					t.Errorf("err=%v (reason %q), want parse: algorithm not allowed", err, got)
				}
			})
		}
	}
}
