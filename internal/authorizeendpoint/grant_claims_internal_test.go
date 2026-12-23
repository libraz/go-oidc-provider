package authorizeendpoint

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
)

func userInfoRequest(names ...string) *authorize.ClaimsRequest {
	out := &authorize.ClaimsRequest{UserInfo: map[string]authorize.ClaimSpec{}}
	for _, name := range names {
		out.UserInfo[name] = authorize.ClaimSpec{}
	}
	return out
}

// The grant names only claims its consent covers: a refusal erases what the
// grant held, and a request without the claims parameter leaves the rest.
func TestGrantWrites_RecordTheConsentedClaims(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		in                grantUpsert
		approved, request []string
	}{
		"no claims parameter": {
			in: grantUpsert{Scope: []string{"openid"}}, approved: []string{"email", "tenant"}, request: []string{"email", "tenant"},
		},
		"scope refused, no claims parameter": {
			in:       grantUpsert{Scope: []string{"openid"}, DeclinedScope: []string{"email"}},
			approved: []string{"tenant"}, request: []string{"tenant"},
		},
		"scope refused, every claim refused": {
			in:       grantUpsert{Scope: []string{"openid"}, DeclinedScope: []string{"email"}, Claims: userInfoRequest()},
			approved: []string{"tenant"},
		},
		"one claim more": {
			in:       grantUpsert{Scope: []string{"openid"}, Claims: userInfoRequest("name"), ApprovedClaims: []string{"name"}},
			approved: []string{"email", "tenant", "name"}, request: []string{"name"},
		},
		"merge, scope refused": {
			in:       grantUpsert{GMAction: gmActionMerge, Scope: []string{"openid"}, DeclinedScope: []string{"email"}, Claims: userInfoRequest()},
			approved: []string{"tenant"},
		},
		"replace": {
			in:       grantUpsert{GMAction: gmActionReplace, Scope: []string{"openid"}, Claims: userInfoRequest("name"), ApprovedClaims: []string{"name"}},
			approved: []string{"name"}, request: []string{"name"},
		},
		"replace, no claims parameter": {in: grantUpsert{GMAction: gmActionReplace, Scope: []string{"openid"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := &store.Grant{
				ID: "grant-1", Subject: "user-1", ClientID: "client-1", Scope: []string{"openid"},
				Claims: authorize.EncodeGrantClaims(nil, userInfoRequest("email", "tenant"), []string{"email", "tenant"}),
			}
			grants := &corruptGrantStore{findResult: g, findBySubjectResult: g}
			tc.in.Subject, tc.in.ClientID, tc.in.GMGrantID = "user-1", "client-1", "grant-1"
			if _, _, err := upsertGrant(context.Background(), resolveDeps(Deps{Grants: grants}), tc.in); err != nil {
				t.Fatalf("upsertGrant: %v", err)
			}
			got := grants.saved.Claims
			if approved := authorize.ApprovedClaims(got); !slices.Equal(approved, tc.approved) {
				t.Errorf("approved = %q, want %q", approved, tc.approved)
			}
			var requested []string
			if req := authorize.DecodeClaimsFromGrant(got); req != nil {
				for name := range req.UserInfo {
					requested = append(requested, name)
				}
			}
			slices.Sort(requested)
			if !slices.Equal(requested, tc.request) {
				t.Errorf("request = %q, want %q", requested, tc.request)
			}
		})
	}
}

// The approved claims count against the limit the authorization_details fill.
func TestGrantWrites_ApprovedClaimsShareTheDetailLimit(t *testing.T) {
	t.Parallel()

	const large = 1 << 14
	g := &store.Grant{
		ID: "grant-1", Subject: "user-1", ClientID: "client-1", Scope: []string{"openid"},
		AuthorizationDetails: numberedDetails(0, 15, large),
	}
	if !authorizationdetails.WithinGrantLimit(g.AuthorizationDetails, 0) {
		t.Fatal("the stored list is over the limit before the write")
	}
	grants := &corruptGrantStore{findResult: g, findBySubjectResult: g}
	_, drops, err := upsertGrant(context.Background(), resolveDeps(Deps{Grants: grants}), grantUpsert{
		Subject: "user-1", ClientID: "client-1", Scope: []string{"openid"},
		ApprovedClaims: []string{strings.Repeat("c", large)},
	})
	if err != nil || drops.details != 1 {
		t.Errorf("dropped = %d, err = %v; want 1 element dropped", drops.details, err)
	}
}
