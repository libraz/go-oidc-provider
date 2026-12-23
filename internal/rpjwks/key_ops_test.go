package rpjwks_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"maps"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// oneClient is a client store that holds a single client.
type oneClient struct {
	store.ClientStore
	client *store.Client
}

func (s oneClient) GetClient(context.Context, string) (*store.Client, error) { return s.client, nil }

// TestKeyOps_BindsEveryPeerJWTVerifier signs a client assertion, a request
// object and a jwt-bearer assertion with a registered key, and varies only
// the key_ops the key was registered with.
func TestKeyOps_BindsEveryPeerJWTVerifier(t *testing.T) {
	t.Parallel()
	const (
		opIssuer = "https://op.example.com"
		clientID = "rp-1"
		idp      = "https://idp.example.com"
	)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := timex.ClockFunc(func() time.Time { return now })
	jwks := func(ops ...string) []byte {
		raw, err := (&josev4.JSONWebKey{Key: &key.PublicKey, KeyID: "k"}).MarshalJSON()
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		var member map[string]any
		if err := json.Unmarshal(raw, &member); err != nil {
			t.Fatalf("decode key: %v", err)
		}
		member["key_ops"] = ops
		out, err := json.Marshal(map[string]any{"keys": []any{member}})
		if err != nil {
			t.Fatalf("marshal jwks: %v", err)
		}
		return out
	}
	sign := func(typ josev4.ContentType, claims map[string]any) string {
		opts := &josev4.SignerOptions{}
		if typ != "" {
			opts.WithType(typ)
		}
		signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: josev4.JSONWebKey{Key: key, KeyID: "k"}}, opts)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		all := map[string]any{"aud": opIssuer, "jti": rand.Text(), "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(2 * time.Minute).Unix()}
		maps.Copy(all, claims)
		payload, err := json.Marshal(all)
		if err != nil {
			t.Fatalf("marshal claims: %v", err)
		}
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		raw, err := jws.CompactSerialize()
		if err != nil {
			t.Fatalf("CompactSerialize: %v", err)
		}
		return raw
	}

	for name, verify := range map[string]func(t *testing.T, jwks []byte) error{
		"client assertion": func(t *testing.T, jwks []byte) error {
			t.Helper()
			resolver, err := clientauth.NewStoreJWKSResolver(oneClient{client: &store.Client{ID: clientID, JWKs: jwks}})
			if err != nil {
				t.Fatalf("NewStoreJWKSResolver: %v", err)
			}
			v := &clientauth.PrivateKeyJWTVerifier{Resolver: resolver, JTIStore: inmem.New(inmem.WithClock(clock)).ConsumedJTIs(), Audience: opIssuer, Clock: clock.Now}
			return v.Verify(ctx, clientID, sign("", map[string]any{"iss": clientID, "sub": clientID}))
		},
		"request object": func(t *testing.T, jwks []byte) error {
			t.Helper()
			v, err := jar.NewVerifier(jar.VerifierConfig{Issuer: opIssuer, Resolver: jar.NewDefaultResolver(clock), JTIs: inmem.New(inmem.WithClock(clock)).ConsumedJTIs(), Clock: clock})
			if err != nil {
				t.Fatalf("jar.NewVerifier: %v", err)
			}
			_, err = v.Verify(ctx, sign("oauth-authz-req+jwt", map[string]any{"iss": clientID, "client_id": clientID, "response_type": "code"}), clientID, &store.Client{ID: clientID, JWKs: jwks})
			return err
		},
		"jwt-bearer assertion": func(t *testing.T, jwks []byte) error {
			t.Helper()
			v, err := assertiongrant.New(assertiongrant.Config{
				Issuers:   []assertiongrant.Issuer{{Issuer: idp, JWKS: jwks}},
				KeySource: rpjwks.New(rpjwks.Config{Clock: clock}), JTIs: inmem.New(inmem.WithClock(clock)).ConsumedJTIs(), OPIssuer: opIssuer, Clock: clock,
			})
			if err != nil {
				t.Fatalf("assertiongrant.New: %v", err)
			}
			_, err = v.Verify(ctx, sign("", map[string]any{"iss": idp, "sub": "u"}), assertiongrant.ClientContext{ID: clientID})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := verify(t, jwks("verify")); err != nil {
				t.Errorf("key_ops [verify]: %v", err)
			}
			if err := verify(t, jwks("deriveKey")); err == nil {
				t.Error("a key registered for key agreement only verified a signature")
			}
		})
	}
}
