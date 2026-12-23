package claimsconsent_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/claimsconsent"
	"github.com/libraz/go-oidc-provider/op/store"
)

func rule() claimsconsent.Rule {
	return claimsconsent.Rule{Custom: map[string][]string{
		"crm": {"tier", "nick#ja"}, "sales": {"tier"}, "labels": {"nick"},
	}}
}

func request(names ...string) *authorize.ClaimsRequest {
	out := &authorize.ClaimsRequest{IDToken: map[string]authorize.ClaimSpec{}, UserInfo: map[string]authorize.ClaimSpec{}}
	for i, name := range names {
		if i%2 == 0 {
			out.IDToken[name] = authorize.ClaimSpec{}
		} else {
			out.UserInfo[name] = authorize.ClaimSpec{}
		}
	}
	return out
}

func names(req *authorize.ClaimsRequest) []string {
	return slices.Sorted(maps.Keys(func() map[string]authorize.ClaimSpec {
		out := maps.Clone(req.IDToken)
		maps.Copy(out, req.UserInfo)
		return out
	}()))
}

func TestRule_ConsentedAndNamed(t *testing.T) {
	t.Parallel()
	req := request("email", "nick", "nick#ja", "sub", "tenant", "tier")
	for name, tc := range map[string]struct {
		scopes, approved []string
		held, named      []string
	}{
		"nothing":            {held: []string{"sub"}, named: []string{"email", "nick", "nick#ja", "tenant", "tier"}},
		"scope":              {scopes: []string{"email"}, held: []string{"email", "sub"}, named: []string{"nick", "nick#ja", "tenant", "tier"}},
		"scope, tagged name": {scopes: []string{"crm"}, held: []string{"nick#ja", "sub", "tier"}, named: []string{"email", "nick", "tenant"}},
		"scope, base name":   {scopes: []string{"labels"}, held: []string{"nick", "nick#ja", "sub"}, named: []string{"email", "tenant", "tier"}},
		"name":               {approved: []string{"nick", "tenant"}, held: []string{"nick", "sub", "tenant"}, named: []string{"email", "nick", "nick#ja", "tenant", "tier"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := names(rule().Consented(req, tc.scopes, tc.approved)); !slices.Equal(got, tc.held) {
				t.Errorf("Consented = %q, want %q", got, tc.held)
			}
			if got := rule().Named(req, tc.scopes); !slices.Equal(got, tc.named) {
				t.Errorf("Named = %q, want %q", got, tc.named)
			}
		})
	}
	if got := names(rule().Held(req, nil)); !slices.Equal(got, []string{"sub"}) {
		t.Errorf("Held without a grant = %q, want sub", got)
	}
}

func TestRule_Permitted(t *testing.T) {
	t.Parallel()
	req := request("email", "tier", "tenant", "sub")
	for name, tc := range map[string]struct {
		client *store.Client
		want   []string
	}{
		"no client":            {want: []string{"sub", "tenant"}},
		"openid only":          {client: &store.Client{ID: "rp", Scopes: []string{"openid"}}, want: []string{"sub", "tenant"}},
		"one of two scopes":    {client: &store.Client{ID: "rp", Scopes: []string{"sales"}}, want: []string{"sub", "tenant", "tier"}},
		"every scope it needs": {client: &store.Client{ID: "rp", Scopes: []string{"crm", "email"}}, want: []string{"email", "sub", "tenant", "tier"}},
	} {
		if got := names(rule().Permitted(req, tc.client)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Permitted = %q, want %q", name, got, tc.want)
		}
	}
}

func TestRule_Amend(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		approved, declined, kept, added, want []string
	}{
		"added":                      {approved: []string{"a", "b"}, added: []string{"a", "c"}, want: []string{"b", "a", "c"}},
		"scope refused":              {approved: []string{"tenant", "tier"}, declined: []string{"crm"}, want: []string{"tenant"}},
		"another scope releases it":  {approved: []string{"tier"}, declined: []string{"crm"}, kept: []string{"sales"}, want: []string{"tier"}},
		"tagged name of the refused": {approved: []string{"nick", "nick#ja"}, declined: []string{"crm"}, want: []string{"nick"}},
	} {
		if got := rule().Amend(tc.approved, tc.declined, tc.kept, tc.added); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Amend = %q, want %q", name, got, tc.want)
		}
	}
}

// The oldest names make room; those of the current request stay whole.
func TestRule_AmendKeepsTheSizeLimit(t *testing.T) {
	t.Parallel()
	const limit = 16 * 1024
	held := make([]string, 20)
	for i := range held {
		held[i] = fmt.Sprintf("%02d%s", i, strings.Repeat("x", 1000))
	}
	got := rule().Amend(held, nil, nil, []string{"new"})
	if size := claimsconsent.Size(got); size > limit || size < limit-1100 {
		t.Errorf("size = %d, want just under %d", size, limit)
	}
	if got[len(got)-1] != "new" || got[len(got)-2] != held[19] || slices.Contains(got, held[0]) {
		t.Error("want the oldest names dropped and the newest kept")
	}
}
