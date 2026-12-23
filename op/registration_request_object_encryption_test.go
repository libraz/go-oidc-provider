package op_test

import (
	"context"
	"crypto/elliptic"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

type requestObjectEncryptionCase struct {
	opts []op.Option
	// decrypts lists the algorithms the OP's keys can decrypt.
	decrypts []string
}

func requestObjectEncryptionCases(t *testing.T) map[string]requestObjectEncryptionCase {
	t.Helper()
	rsaKey := op.EncryptionKey{KeyID: "enc-rsa", PrivateKey: mustRSA(t)}
	ecKey := op.EncryptionKey{KeyID: "enc-ec", PrivateKey: mustECDSA(t, elliptic.P256())}
	ecAlgs := []string{"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"}
	return map[string]requestObjectEncryptionCase{
		"no key": {nil, nil},
		"EC key": {[]op.Option{op.WithEncryptionKeyset(op.EncryptionKeyset{ecKey})}, ecAlgs},
		"EC key with a declared alg": {
			[]op.Option{op.WithEncryptionKeyset(op.EncryptionKeyset{
				{KeyID: "enc-ec", PrivateKey: ecKey.PrivateKey, Algorithm: "ECDH-ES+A256KW"},
			})},
			[]string{"ECDH-ES+A256KW"},
		},
		"RSA key": {[]op.Option{op.WithEncryptionKeyset(op.EncryptionKeyset{rsaKey})}, []string{"RSA-OAEP-256"}},
		"both": {
			[]op.Option{op.WithEncryptionKeyset(op.EncryptionKeyset{rsaKey, ecKey})},
			append([]string{"RSA-OAEP-256"}, ecAlgs...),
		},
	}
}

// TestIntegration_DCR_RequestObjectEncryptionNeedsAnOPKey lets a client
// register request object encryption with exactly the algorithms the OP
// holds a decryption key for, and with none when it holds no key.
func TestIntegration_DCR_RequestObjectEncryptionNeedsAnOPKey(t *testing.T) {
	t.Parallel()

	for name, tc := range requestObjectEncryptionCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := dcrFixedClock()
			opts := append(dcrBaseOpts(t, inmem.New(inmem.WithClock(clock)), clock),
				op.WithDynamicRegistration(op.DynamicRegistration{}), op.WithFeature(feature.JAR))
			provider, err := op.New(append(opts, tc.opts...)...)
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}
			srv := httptest.NewServer(provider)
			t.Cleanup(srv.Close)
			for _, alg := range op.SupportedEncryptionAlgs() {
				issued, err := provider.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
				if err != nil {
					t.Fatalf("IssueInitialAccessToken: %v", err)
				}
				created := postJSON(t, srv.URL+"/oidc/register", issued.Value, map[string]any{
					"redirect_uris":                 []string{"https://rp.test.invalid/callback"},
					"jwks_uri":                      "https://rp.test.invalid/jwks.json",
					"request_object_encryption_alg": alg,
					"request_object_encryption_enc": "A256GCM",
				})
				if slices.Contains(tc.decrypts, alg) {
					if created.status != http.StatusCreated {
						t.Errorf("%s: status=%d body=%s, want 201", alg, created.status, created.raw)
					}
				} else if created.status != http.StatusBadRequest || created.body["error"] != "invalid_client_metadata" {
					t.Errorf("%s: status=%d body=%s, want 400 invalid_client_metadata", alg, created.status, created.raw)
				}
			}
		})
	}
}

// TestCIMD_RequestObjectEncryptionNeedsAnOPKey applies the same rule to a
// client that describes itself in a metadata document.
func TestCIMD_RequestObjectEncryptionNeedsAnOPKey(t *testing.T) {
	t.Parallel()

	for name, tc := range requestObjectEncryptionCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doc := newCIMDDocServer(t, map[string]any{
				"request_object_encryption_alg": "RSA-OAEP-256",
				"request_object_encryption_enc": "A256GCM",
			})
			tk := newCIMDProvider(t, append(tc.opts, op.WithFeature(feature.JAR))...)
			flow := newCIMDFlow(t, tk, doc.id)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
				tk.Server.URL+"/oidc/auth?"+flow.authorizeQuery(true).Encode(), http.NoBody)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp := flow.do(t, req)
			_ = resp.Body.Close()
			accepted := slices.Contains(tc.decrypts, "RSA-OAEP-256")
			if started := resp.StatusCode == http.StatusFound; started != accepted {
				t.Errorf("/authorize status=%d, want the sign-in to start: %t", resp.StatusCode, accepted)
			}
			if doc.hits.Load() == 0 {
				t.Error("the metadata document was never fetched")
			}
		})
	}
}
