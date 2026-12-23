package op_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestStaticClients_RejectUnverifiableSecretHash requires New and
// SyncStaticClients to refuse a stored secret no presented secret can
// match, naming the client and field but never the value.
func TestStaticClients_RejectUnverifiableSecretHash(t *testing.T) {
	t.Parallel()

	const id = "svc"
	usable := map[string]string{"argon2id": syncHash(t, 1)}
	_, minted, err := op.NewClientSecret()
	if err != nil {
		t.Fatalf("NewClientSecret: %v", err)
	}
	usable["high entropy"] = minted
	unusable := map[string]string{
		"plaintext":              "plaintext-value-in-the-wrong-field",
		"truncated argon2id":     "$argon2id$v=19$m=1",
		"argon2id below floor":   "$argon2id$v=19$m=8,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"bcrypt":                 "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
		"truncated high entropy": minted[:len(minted)/2],
	}
	seedFor := map[string]func(hash string) op.ConfidentialClient{
		"SecretHash": func(hash string) op.ConfidentialClient {
			return op.ConfidentialClient{ID: id, SecretHash: hash, RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}}
		},
		"PreviousSecretHash": func(hash string) op.ConfidentialClient {
			return op.ConfidentialClient{
				ID: id, SecretHash: minted, PreviousSecretHash: hash,
				PreviousSecretExpiresAt: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
				RedirectURIs:            []string{syncRedirect}, Scopes: []string{"openid"},
			}
		},
	}
	for field, seed := range seedFor {
		for name, hash := range usable {
			if _, err := op.New(append(staticClientBaseOpts(t), op.WithStaticClients(seed(hash)))...); err != nil {
				t.Errorf("New with %s %s: %v", name, field, err)
			}
			if _, err := op.SyncStaticClients(t.Context(), inmem.New(), seed(hash)); err != nil {
				t.Errorf("SyncStaticClients with %s %s: %v", name, field, err)
			}
		}
		for name, hash := range unusable {
			st := inmem.New()
			_, newErr := op.New(append(staticClientBaseOpts(t), op.WithStaticClients(seed(hash)))...)
			_, syncErr := op.SyncStaticClients(t.Context(), st, seed(hash))
			for caller, err := range map[string]error{"New": newErr, "SyncStaticClients": syncErr} {
				if err == nil {
					t.Errorf("%s accepted a %s %s", caller, name, field)
					continue
				}
				if msg := err.Error(); !strings.Contains(msg, id) || !strings.Contains(msg, ": "+field+" ") || strings.Contains(msg, hash) {
					t.Errorf("%s with a %s %s: error %q must name the client and field, not the value", caller, name, field, msg)
				}
			}
			if _, err := st.GetClient(t.Context(), id); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("SyncStaticClients wrote a client with a %s %s: %v", name, field, err)
			}
		}
	}
}
