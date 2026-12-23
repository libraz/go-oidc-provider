package clientauth_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestPrivateKeyJWTVerifier_Typ pins the assertion's type: a JWT that names
// another purpose does not authenticate a client. RFC 10070 §4 keeps an
// untyped assertion acceptable.
func TestPrivateKeyJWTVerifier_Typ(t *testing.T) {
	t.Parallel()

	const clientID = "rp-1"
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	priv := advisoryKey(t)
	verifier := advisoryVerifier(t, priv, now)

	type absent struct{}
	for _, tc := range []struct {
		typ  any
		pass bool
	}{
		{absent{}, true},
		{"JWT", true},
		{"jwt", true},
		{"application/JWT", true},
		{"client-authentication+jwt", true},
		{"Application/Client-Authentication+JWT", true},
		{"dpop+jwt", false},
		{"at+jwt", false},
		{"application/at+jwt", false},
		{"logout+jwt", false},
		{"oauth-authz-req+jwt", false},
		{"secevent+jwt", false},
		{"token-introspection+jwt", false},
		{"", false},
		{1, false},
		{[]string{"JWT"}, false},
	} {
		t.Run(fmt.Sprintf("%T %v", tc.typ, tc.typ), func(t *testing.T) {
			t.Parallel()
			opts := &josev4.SignerOptions{}
			if _, omit := tc.typ.(absent); !omit {
				opts = opts.WithHeader(josev4.HeaderType, tc.typ)
			}
			signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: josev4.JSONWebKey{
				Key: priv, KeyID: "rp-key-1", Algorithm: string(josev4.ES256), Use: "sig",
			}}, opts)
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			raw, err := jwt.Signed(signer).Claims(map[string]any{
				"iss": clientID, "sub": clientID, "aud": advisoryAud, "jti": t.Name(),
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			}).Serialize()
			if err != nil {
				t.Fatalf("Serialize: %v", err)
			}
			err = verifier.Verify(context.Background(), clientID, raw)
			if tc.pass && err != nil {
				t.Errorf("refused: %v", err)
			}
			if !tc.pass && !errors.Is(err, clientauth.ErrAssertionMalformed) {
				t.Errorf("err=%v, want ErrAssertionMalformed", err)
			}
		})
	}
}

// TestPrivateKeyJWTVerifier_RefusesAnAcceptedRequestObject presents one JWT
// twice. A request object travels through the browser, so whoever sees it
// must not be able to authenticate as the client with it.
func TestPrivateKeyJWTVerifier_RefusesAnAcceptedRequestObject(t *testing.T) {
	t.Parallel()

	const clientID = "rp-1"
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	priv := advisoryKey(t)
	st := inmem.New(inmem.WithClock(fixedClock{now: now}))
	registerAssertionClient(t, st, clientID, "rp-key-1", &priv.PublicKey)
	client, err := st.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	raw := signAssertionWithHeader(t, priv, "rp-key-1", map[string]any{"typ": "oauth-authz-req+jwt"}, map[string]any{
		"iss": clientID, "sub": clientID, "client_id": clientID, "aud": advisoryAud, "jti": "one-jwt",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"response_type": "code",
	})

	keys, err := clientauth.NewStoreJWKSResolver(st.Clients())
	if err != nil {
		t.Fatal(err)
	}
	requestObjects, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer: advisoryAud, Clock: fixedClock{now: now}, JTIs: st.ConsumedJTIs(), Resolver: requestObjectKeys{keys},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := requestObjects.Verify(context.Background(), raw, clientID, client); err != nil {
		t.Fatalf("request object refused, so the test shows nothing: %v", err)
	}
	if err := advisoryVerifier(t, priv, now).Verify(context.Background(), clientID, raw); !errors.Is(err, clientauth.ErrAssertionMalformed) {
		t.Errorf("client_assertion err=%v, want ErrAssertionMalformed", err)
	}
}

type requestObjectKeys struct{ keys *clientauth.StoreJWKSResolver }

func (r requestObjectKeys) Resolve(ctx context.Context, c *store.Client) (*josev4.JSONWebKeySet, error) {
	return r.keys.JWKS(ctx, c.ID)
}
