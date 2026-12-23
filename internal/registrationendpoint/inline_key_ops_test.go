package registrationendpoint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

const (
	ecMembers        = `"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"`
	keyOpsRedirect   = "https://rp.test.invalid/callback"
	unusableKeyLabel = "no-public-operation"
)

// unusableKeys are public keys whose use and key_ops leave the OP nothing to
// do with them.
var unusableKeys = map[string]string{
	"private-key operation": `{` + ecMembers + `,"kid":"` + unusableKeyLabel + `","key_ops":["sign"]}`,
	"conflicts with use":    `{` + ecMembers + `,"kid":"` + unusableKeyLabel + `","use":"enc","key_ops":["unwrapKey"]}`,
	"unknown operation":     `{` + ecMembers + `,"kid":"` + unusableKeyLabel + `","key_ops":["frobnicate"]}`,
}

func keySet(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

func usableKey(kid string) string {
	return `{` + ecMembers + `,"kid":"` + kid + `","use":"sig"}`
}

func requireKeyNamed(tb testing.TB, description string) {
	tb.Helper()
	for _, want := range []string{"key_ops", unusableKeyLabel} {
		if !strings.Contains(description, want) {
			tb.Errorf("error %q does not name %q", description, want)
		}
	}
}

// TestInlineJWKS_UnusableKeyHandedOverIsRefused pins that a key set the
// client or the operator hands over is refused for a key that can never
// serve, and names it. The usable key beside it would otherwise hide that.
func TestInlineJWKS_UnusableKeyHandedOverIsRefused(t *testing.T) {
	t.Parallel()
	for name, unusable := range unusableKeys {
		jwks := keySet(usableKey("usable"), unusable)
		t.Run("POST/"+name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{})
			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
			resp := f.post(t, map[string]any{"redirect_uris": []string{keyOpsRedirect}, "jwks": json.RawMessage(jwks)}, iat)
			defer resp.Body.Close()
			body := decodeBody(t, resp)
			if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" {
				t.Fatalf("status = %d, body = %v, want a 400 invalid_client_metadata", resp.StatusCode, body)
			}
			description, _ := body["error_description"].(string)
			requireKeyNamed(t, description)
		})
		t.Run("static client/"+name, func(t *testing.T) {
			t.Parallel()
			err := registrationendpoint.ValidateStaticClient(store.Client{
				ID: "static", RedirectURIs: []string{keyOpsRedirect},
				GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
				TokenEndpointAuthMethod: op.AuthPrivateKeyJWT.String(), JWKs: []byte(jwks),
				Source: store.ClientSourceStatic,
			}, registrationendpoint.StaticClientValidationOptions{
				AllowedGrantTypes:    []string{"authorization_code"},
				AllowedResponseTypes: []string{"code"},
			})
			if err == nil {
				t.Fatal("the seed was accepted")
			}
			requireKeyNamed(t, err.Error())
		})
	}
}

// TestInlineJWKS_UnusableKeyInDocumentIsSkipped pins that a fetched client
// metadata document is read like a fetched key set: the unusable key is
// ignored, the client authenticates with the other one, and only a set with
// nothing usable is refused.
func TestInlineJWKS_UnusableKeyInDocumentIsSkipped(t *testing.T) {
	t.Parallel()
	const documentURL = "https://app.example.com/client.json"
	validate := func(tb testing.TB, jwks string) (*store.Client, error) {
		tb.Helper()
		raw, err := json.Marshal(map[string]any{
			"client_id": documentURL, "redirect_uris": []string{"http://127.0.0.1:3000/callback"},
			"token_endpoint_auth_method": op.AuthPrivateKeyJWT, "jwks": json.RawMessage(jwks),
		})
		if err != nil {
			tb.Fatalf("marshal the document: %v", err)
		}
		return registrationendpoint.ValidateClientMetadataDocument(raw, documentURL, registrationendpoint.MetadataDocumentOptions{})
	}
	for name, unusable := range unusableKeys {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			public, err := json.Marshal(josev4.JSONWebKey{Key: key.Public(), KeyID: "usable", Use: "sig", Algorithm: "ES256"})
			if err != nil {
				t.Fatal(err)
			}
			client, err := validate(t, keySet(unusable, string(public)))
			if err != nil {
				t.Fatalf("the document was refused: %v", err)
			}

			signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: key}, nil)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign([]byte("assertion"))
			if err != nil {
				t.Fatal(err)
			}
			compact, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			assertion, err := josev4.ParseSigned(compact, []josev4.SignatureAlgorithm{josev4.ES256})
			if err != nil {
				t.Fatal(err)
			}
			keys, err := rpjwks.ParseKeySet(client.JWKs)
			if err != nil {
				t.Fatalf("read the client's keys: %v", err)
			}
			if _, err := rpjwks.VerifySignature(assertion, keys); err != nil {
				t.Errorf("the usable key does not verify the client: %v", err)
			}

			if _, err := validate(t, keySet(unusable)); err == nil {
				t.Error("a document with no usable key was accepted")
			}
		})
	}
}

// TestManage_Update_StoredUnusableKey updates clients stored with a key set
// that registration refuses. Sending the set back as stored goes through;
// changing it, or asking it for a new purpose, is judged like a registration.
func TestManage_Update_StoredUnusableKey(t *testing.T) {
	t.Parallel()
	const unusable = `{` + ecMembers + `,"kid":"` + unusableKeyLabel + `","key_ops":["sign"]}`
	type update struct {
		stored, sent string
		members      map[string]any
		want         int
		wantError    string
	}
	cases := map[string]update{
		"other members in another order": {
			stored: keySet(usableKey("usable"), unusable),
			sent:   `{ "keys": [ ` + usableKey("usable") + `, {"key_ops":["sign"],"kid":"` + unusableKeyLabel + `",` + ecMembers + `} ] }`,
			want:   http.StatusOK,
		},
		"nothing usable, as stored": {
			stored: keySet(unusable), sent: keySet(unusable),
			want: http.StatusOK,
		},
		"nothing usable, purpose added": {
			stored: keySet(unusable), sent: keySet(unusable),
			members:   map[string]any{"request_object_signing_alg": "ES256"},
			want:      http.StatusBadRequest,
			wantError: "request_object_signing_alg",
		},
		"unusable key dropped": {
			stored: keySet(usableKey("usable"), unusable), sent: keySet(usableKey("usable")),
			want: http.StatusOK,
		},
	}
	for name, key := range unusableKeys {
		stored := keySet(usableKey("usable"), key)
		cases["as stored/"+name] = update{stored: stored, sent: stored, want: http.StatusOK}
		cases["changed/"+name] = update{
			stored: stored, sent: keySet(usableKey("rotated"), key),
			want: http.StatusBadRequest, wantError: unusableKeyLabel,
		}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newFixture(t, op.DynamicRegistration{})
			created := f.register(t, minimalMetadata())
			client, err := f.prov.Store.GetClient(ctx, created.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			client.JWKs = []byte(tc.stored)
			if err := f.prov.Store.UpdateClient(ctx, client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}

			metadata := minimalMetadata()
			metadata["client_name"], metadata["jwks"] = "renamed", json.RawMessage(tc.sent)
			for member, value := range tc.members {
				metadata[member] = value
			}
			resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, metadata)
			defer resp.Body.Close()
			body := decodeBody(t, resp)
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d; body = %v", resp.StatusCode, tc.want, body)
			}
			if tc.want == http.StatusOK {
				if body["client_name"] != "renamed" {
					t.Errorf("update not applied: %v", body)
				}
				return
			}
			if description, _ := body["error_description"].(string); !strings.Contains(description, tc.wantError) {
				t.Errorf("error_description = %q does not name %q", description, tc.wantError)
			}
		})
	}
}
