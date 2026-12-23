package refresh_test

import (
	"slices"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
)

// TestExchange_StoredScopeWithSpaceIsLeftOut pins that a chain written with an
// entry holding a space keeps rotating without granting that entry.
func TestExchange_StoredScopeWithSpaceIsLeftOut(t *testing.T) {
	t.Parallel()

	f := newFixture(t, time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC))
	in := goodIssue()
	in.Scope = []string{"openid", "read", "a b"}
	token, err := f.issuer.Issue(t.Context(), in)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	for _, pass := range []string{"rotation", "grace retry"} {
		out, err := f.exchanger.Exchange(t.Context(), refresh.ExchangeInput{Token: token, ClientID: "client-1"})
		if err != nil {
			t.Fatalf("%s: %v", pass, err)
		}
		if want := []string{"openid", "read"}; !slices.Equal(out.Scope, want) {
			t.Errorf("%s: scope = %q, want %q", pass, out.Scope, want)
		}
	}
}
