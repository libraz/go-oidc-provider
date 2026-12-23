package op_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestStaticClientID_Refused covers client IDs no store can be relied on to
// tell apart from another one. A store may compare "rp" and "rp " as equal.
func TestStaticClientID_Refused(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"", " ", "rp ", " rp", "rp\t", "rp\n", "rp\u00a0", "\u3000rp"} {
		seeds := []op.ClientSeed{
			op.PublicClient{ID: "ok", RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}},
			op.PublicClient{ID: id, RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}},
		}
		t.Run("New/"+strconv.QuoteToASCII(id), func(t *testing.T) {
			t.Parallel()
			_, err := op.New(testkit.MinimalOptions(t, op.WithStaticClients(seeds...))...)
			requireStaticClientIDRefusal(t, err, id)
		})
		t.Run("Sync/"+strconv.QuoteToASCII(id), func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			_, err := op.SyncStaticClients(t.Context(), st, seeds...)
			requireStaticClientIDRefusal(t, err, id)
			if _, err := st.GetClient(t.Context(), "ok"); err == nil {
				t.Error("the valid seed was written although the call failed")
			}
		})
	}
}

func requireStaticClientIDRefusal(t *testing.T, err error, id string) {
	t.Helper()
	if err == nil {
		t.Fatalf("client ID %q was accepted", id)
	}
	want := "client_id " + strconv.Quote(id) + " must not have leading or trailing white space"
	if id == "" {
		want = "client_id must not be empty"
	}
	if !strings.Contains(err.Error(), "WithStaticClients[1]: "+want) {
		t.Errorf("err = %v, want it to name the seed and say %q", err, want)
	}
}

// TestStaticClientID_InnerSpaceAccepted keeps the rule to the ends of the ID.
func TestStaticClientID_InnerSpaceAccepted(t *testing.T) {
	t.Parallel()

	seed := op.PublicClient{ID: "my rp", RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}}
	if _, err := op.New(testkit.MinimalOptions(t, op.WithStaticClients(seed))...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
}
