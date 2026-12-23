package op_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestStaticClientID_Refused covers client IDs a store may not tell apart
// from another one, as "rp" and "rp ", and those no shipped store can hold.
func TestStaticClientID_Refused(t *testing.T) {
	t.Parallel()

	const (
		empty      = " must not be empty"
		outer      = " must not have leading or trailing white space"
		unstorable = " must be valid UTF-8 without a NUL byte and at most 255 characters"
	)
	for id, want := range map[string]string{
		"": empty, " ": outer, "rp ": outer, " rp": outer, "rp\t": outer, "rp\n": outer, "rp\u00a0": outer, "\u3000rp": outer,
		"r\x00p": unstorable, "r\xffp": unstorable, strings.Repeat("r", 256): unstorable,
	} {
		seeds := []op.ClientSeed{
			op.PublicClient{ID: "ok", RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}},
			op.PublicClient{ID: id, RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}},
		}
		t.Run("New/"+strconv.QuoteToASCII(id), func(t *testing.T) {
			t.Parallel()
			_, err := op.New(testkit.MinimalOptions(t, op.WithStaticClients(seeds...))...)
			requireStaticClientIDRefusal(t, err, id, want)
		})
		t.Run("Sync/"+strconv.QuoteToASCII(id), func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			_, err := op.SyncStaticClients(t.Context(), st, seeds...)
			requireStaticClientIDRefusal(t, err, id, want)
			if _, err := st.GetClient(t.Context(), "ok"); err == nil {
				t.Error("the valid seed was written although the call failed")
			}
		})
	}
}

func requireStaticClientIDRefusal(t *testing.T, err error, id, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("client ID %q was accepted", id)
	}
	want := "client_id " + strconv.Quote(id) + reason
	if id == "" {
		want = "client_id must not be empty"
	}
	if !strings.Contains(err.Error(), "WithStaticClients[1]: "+want) {
		t.Errorf("err = %v, want it to name the seed and say %q", err, want)
	}
}

// TestStaticClientID_Accepted keeps the white space rule to the ends of the
// ID and counts its length in characters.
func TestStaticClientID_Accepted(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"my rp", strings.Repeat("客", 255)} {
		seed := op.PublicClient{ID: id, RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}}
		if _, err := op.New(testkit.MinimalOptions(t, op.WithStaticClients(seed))...); err != nil {
			t.Errorf("client ID %q: %v", id, err)
		}
	}
}
