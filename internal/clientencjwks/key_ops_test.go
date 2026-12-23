package clientencjwks_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestResolveRecipient_HonoursKeyOps registers one RSA key whose key_ops
// name its purpose. Every encrypted response (ID Token, UserInfo, JARM,
// introspection) picks its recipient here.
func TestResolveRecipient_HonoursKeyOps(t *testing.T) {
	t.Parallel()
	raw, err := rsaPublicJWK(mustRSAKey(t), "k1", "", "").MarshalJSON()
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	for name, tc := range map[string]struct {
		ops  []string
		want error
	}{
		"verify only": {ops: []string{"verify"}, want: clientencjwks.ErrNoMatchingKey},
		"wrapKey":     {ops: []string{"wrapKey"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var member map[string]any
			if err := json.Unmarshal(raw, &member); err != nil {
				t.Fatalf("decode key: %v", err)
			}
			member["key_ops"] = tc.ops
			jwks, err := json.Marshal(map[string]any{"keys": []any{member}})
			if err != nil {
				t.Fatalf("marshal jwks: %v", err)
			}
			_, err = clientencjwks.New(clientencjwks.Config{}).ResolveRecipient(
				context.Background(), &store.Client{ID: "rp", JWKs: jwks}, "RSA-OAEP-256", "A256GCM",
			)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
