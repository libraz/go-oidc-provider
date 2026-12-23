package op_test

import (
	"crypto/elliptic"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// loadPublicWithKeyOps writes key as a one-key JWKS file whose key_ops member
// is keyOps (absent when empty), loads it and returns the result.
func loadPublicWithKeyOps(t *testing.T, key any, keyOps string) []byte {
	t.Helper()
	raw, err := json.Marshal(josev4.JSONWebKey{Key: key, KeyID: "k1"})
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatalf("decode JWK: %v", err)
	}
	if keyOps != "" {
		members["key_ops"] = json.RawMessage(keyOps)
	}
	file, err := json.Marshal(map[string]any{"keys": []any{members}})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatalf("write JWKS: %v", err)
	}
	out, err := op.LoadPublicJWKS(path)
	if err != nil {
		t.Fatalf("LoadPublicJWKS: %v", err)
	}
	return out
}

// TestLoadPublicJWKS_KeyOps pins that the public half of a private key names
// the public operations (RFC 7517 §4.3) and that a public key keeps its own.
func TestLoadPublicJWKS_KeyOps(t *testing.T) {
	t.Parallel()

	private := mustECDSA(t, elliptic.P256())
	for _, tc := range []struct {
		name     string
		key      any
		in, want string
	}{
		{"private, absent", private, ``, ``},
		{"private, sign", private, `["sign"]`, `["verify"]`},
		{"private, sign and verify", private, `["sign","verify"]`, `["verify"]`},
		{"private, decrypt and unwrapKey", private, `["decrypt","unwrapKey"]`, `["encrypt","wrapKey"]`},
		{"private, key agreement", private, `["sign","deriveKey","deriveBits"]`, `["verify","deriveKey","deriveBits"]`},
		{"private, unregistered value", private, `["custom"]`, `["custom"]`},
		{"private, malformed", private, `"sign"`, `"sign"`},
		{"public, verify", &private.PublicKey, `["verify"]`, `["verify"]`},
		{"public, sign", &private.PublicKey, `["sign"]`, `["sign"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var set struct {
				Keys []map[string]json.RawMessage `json:"keys"`
			}
			if err := json.Unmarshal(loadPublicWithKeyOps(t, tc.key, tc.in), &set); err != nil {
				t.Fatalf("decode result: %v", err)
			}
			got := string(set.Keys[0]["key_ops"])
			if got != tc.want {
				t.Errorf("key_ops = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestLoadPublicJWKS_SigningKeyAuthenticatesItsClient registers a client with
// the public half of a key marked for signing only and lets it authenticate.
func TestLoadPublicJWKS_SigningKeyAuthenticatesItsClient(t *testing.T) {
	t.Parallel()

	key := mustECDSA(t, elliptic.P256())
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	f := &aliasedOP{key: key, now: now, tk: testkit.NewProvider(t,
		testkit.WithClock(fakeClock{now: now}),
		testkit.WithOptions(op.WithStaticClients(op.PrivateKeyJWTClient{
			ID:           aliasClientID,
			JWKS:         loadPublicWithKeyOps(t, key, `["sign"]`),
			RedirectURIs: []string{aliasCallback},
			Scopes:       []string{"openid"},
		})),
	)}
	if got := f.token(t, f.tk.Issuer); got != "invalid_grant" {
		t.Errorf("error = %q, want invalid_grant: the client authenticates and only its code is unknown", got)
	}
	f.key = mustECDSA(t, elliptic.P256())
	if got := f.token(t, f.tk.Issuer); got != "invalid_client" {
		t.Errorf("error with another key = %q, want invalid_client", got)
	}
}
