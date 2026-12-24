package tokenendpoint

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestRefreshReads_CarryTheKeyIntoTheTransaction encrypts with the key looked
// up before, though a lookup made now would fail.
func TestRefreshReads_CarryTheKeyIntoTheTransaction(t *testing.T) {
	t.Parallel()
	resolver := clientencjwks.New(clientencjwks.Config{})
	reads := &refreshReads{idTokenKey: resolver.Recipient(t.Context(), &store.Client{}, "", "")}
	tx, err := inmem.New().BeginTx(t.Context())
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	keyless := &store.Client{IDTokenEncryptedResponseAlg: "RSA-OAEP-256", IDTokenEncryptedResponseEnc: "A256GCM"} //nolint:gosec // alg names, no credential
	deps := Deps{ClientEncJWKs: resolver}
	if _, err := maybeEncryptIDToken(t.Context(), deps, keyless, "signed"); err == nil {
		t.Fatal("a lookup made now succeeded; this case needs one that fails")
	}
	got, err := maybeEncryptIDToken(t.Context(), reads.bindTo(deps, tx, audit.Discard()), keyless, "signed")
	if err != nil || got != "signed" {
		t.Errorf("id_token = %q, %v, want the outcome of the earlier lookup", got, err)
	}
}
