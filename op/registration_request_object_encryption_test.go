package op_test

import (
	"context"
	"crypto/elliptic"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// requestObjectEncryptionCases pairs an OP configuration with whether a
// client may state that it encrypts request objects with RSA-OAEP-256.
func requestObjectEncryptionCases(t *testing.T) map[string]struct {
	opts     []op.Option
	accepted bool
} {
	t.Helper()
	keyset := func(key any) op.Option {
		return op.WithEncryptionKeyset(op.EncryptionKeyset{{KeyID: "enc-1", PrivateKey: key}})
	}
	return map[string]struct {
		opts     []op.Option
		accepted bool
	}{
		"no decryption key":       {nil, false},
		"key of another family":   {[]op.Option{keyset(mustECDSA(t, elliptic.P256()))}, false},
		"key that can decrypt it": {[]op.Option{keyset(mustRSA(t))}, true},
	}
}

// TestIntegration_DCR_RequestObjectEncryptionNeedsAnOPKey lets a client
// register request object encryption only with an algorithm the OP holds a
// decryption key for, the set discovery advertises.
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
			issued, err := provider.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
			if err != nil {
				t.Fatalf("IssueInitialAccessToken: %v", err)
			}
			created := postJSON(t, srv.URL+"/oidc/register", issued.Value, map[string]any{
				"redirect_uris":                 []string{"https://rp.test.invalid/callback"},
				"jwks_uri":                      "https://rp.test.invalid/jwks.json",
				"request_object_encryption_alg": "RSA-OAEP-256",
				"request_object_encryption_enc": "A256GCM",
			})
			if tc.accepted {
				if created.status != http.StatusCreated {
					t.Errorf("status=%d body=%s, want 201", created.status, created.raw)
				}
			} else if created.status != http.StatusBadRequest || created.body["error"] != "invalid_client_metadata" {
				t.Errorf("status=%d body=%s, want 400 invalid_client_metadata", created.status, created.raw)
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
			if started := resp.StatusCode == http.StatusFound; started != tc.accepted {
				t.Errorf("/authorize status=%d, want the sign-in to start: %t", resp.StatusCode, tc.accepted)
			}
			if doc.hits.Load() == 0 {
				t.Error("the metadata document was never fetched")
			}
		})
	}
}
