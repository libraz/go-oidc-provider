package op_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// foldingStore answers every client lookup with the lower-cased ID's record.
type foldingStore struct{ *inmem.Store }

func (s foldingStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return s.Store.GetClient(ctx, strings.ToLower(id))
}

func (s foldingStore) Clients() store.ClientStore { return s }

// TestStaticClients_RecordOfAnotherIDBlocksTheSeed pins that a seed is never
// compared with, or written over, the record of a client with another ID, and
// that the error names both.
func TestStaticClients_RecordOfAnotherIDBlocksTheSeed(t *testing.T) {
	t.Parallel()
	for name, start := range map[string]func(store.Store, op.ClientSeed) error{
		"New": func(st store.Store, seed op.ClientSeed) error {
			_, err := op.New(syncProviderOpts(t, st, seed)...)
			return err
		},
		"SyncStaticClients": func(st store.Store, seed op.ClientSeed) error {
			_, err := op.SyncStaticClients(t.Context(), st, seed)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := foldingStore{inmem.New()}
			if _, err := op.SyncStaticClients(t.Context(), st, syncSeed(t, "rp", "public", 1, 1)); err != nil {
				t.Fatalf("seed rp: %v", err)
			}
			err := start(st, syncSeed(t, "RP", "public", 2, 1))
			if !errors.Is(err, store.ErrConflict) {
				t.Fatalf("error = %v, want a conflict", err)
			}
			assertErrorMentions(t, err, "client RP", `record of client "rp"`, "use that ID in the seed", "rename one of them")
			kept, err := st.Store.GetClient(t.Context(), "rp")
			if err != nil || len(kept.Scopes) != 1 {
				t.Errorf("stored client = %+v (%v), want it untouched", kept, err)
			}
		})
	}
}
