package clientencjwks_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestResolveRecipient_DocumentClientsHaveTheirOwnBudget confirms a client
// known only from its metadata document is refused once such clients hold
// their share of the load slots, while a registered client still loads.
//
//nolint:paralleltest // holds slots of the process-wide gate.
func TestResolveRecipient_DocumentClientsHaveTheirOwnBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()
	document := &store.Client{Source: store.ClientSourceMetadataDocument, JWKsURI: srv.URL + "/document"}
	gate := remotecache.ClientLoadGate(document, remotecache.LoadGate{})
	for range remotecache.UnregisteredMaxInflight {
		release, err := gate.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		t.Cleanup(release)
	}

	r := clientencjwks.New(clientencjwks.Config{AllowPrivateNetwork: true})
	resolve := func(c *store.Client) error {
		_, err := r.ResolveRecipient(context.Background(), c, "RSA-OAEP-256", "A256GCM")
		return err
	}
	if err := resolve(document); !errors.Is(err, remotecache.ErrOverloaded) {
		t.Errorf("document client: err=%v want ErrOverloaded", err)
	}
	registered := &store.Client{Source: store.ClientSourceStatic, JWKsURI: srv.URL + "/registered"}
	if err := resolve(registered); !errors.Is(err, clientencjwks.ErrNoMatchingKey) {
		t.Errorf("registered client: err=%v want the loaded, empty key set", err)
	}
}
