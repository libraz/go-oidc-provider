package scenarios_test

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestGrantManagement_MergeBeyondTheLimitChangesNothing merges into a grant
// that has no room left. The client gets the refusal at its redirect_uri, and
// the grant keeps everything it held.
func TestGrantManagement_MergeBeyondTheLimitChangesNothing(t *testing.T) {
	t.Parallel()
	const roomLeft = 500
	payment, err := json.Marshal([]any{rarPayment(1, strings.Repeat("x", 2*roomLeft))})
	if err != nil {
		t.Fatal(err)
	}
	const tooManyDetails = "the grant would hold too many authorization_details"
	for name, tc := range map[string]struct {
		created     url.Values
		fullDetails bool
		merged      url.Values
		description string
	}{
		"details over their limit":        {claimsMembers("tenant"), true, url.Values{"authorization_details": {string(payment)}}, tooManyDetails},
		"a claim name beside the details": {claimsMembers("tenant"), true, fillerClaims(1, 1), tooManyDetails},
		"claim names over their limit":    {fillerClaims(1, 8), false, fillerClaims(2, 15), "the grant would hold too many claims"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			capture := scenariokit.NewAuditCapture()
			f := newClaimsConsentFixture(t, acceptAnyRARDetail(), op.WithAuditLogger(capture.Logger()), op.WithGrantManagement(op.GrantManagement{
				Actions: []op.GrantManagementAction{op.GrantActionCreate, op.GrantActionMerge},
			}))
			tc.created.Set("grant_management_action", string(op.GrantActionCreate))
			grantID, _ := f.authorize(t, "openid", tc.created).Raw["grant_id"].(string)
			before, err := f.tk.Store.Grants().Find(t.Context(), grantID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.fullDetails {
				empty, err := json.Marshal([]any{rarPayment(0, "")})
				if err != nil {
					t.Fatal(err)
				}
				before.AuthorizationDetails = []map[string]any{rarPayment(0, strings.Repeat("x", 256<<10-len(empty)-roomLeft))}
				if err := f.tk.Store.Grants().Save(t.Context(), before); err != nil {
					t.Fatal(err)
				}
			}

			tc.merged.Set("grant_management_action", string(op.GrantActionMerge))
			tc.merged.Set("grant_id", grantID)
			redirectURI := f.rp.RedirectURIs[0]
			flow := scenariokit.RunCodeFlowWithClient(t, f.tk, f.browser, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
				ClientID: f.rp.ID, RedirectURI: redirectURI, Scope: "openid", State: "merge-state", PKCE: scenariokit.NewPKCEPair(""), Extra: tc.merged,
			})
			if flow.Code != "" || flow.Error != "invalid_request" || flow.ErrorDesc != tc.description {
				t.Errorf("code = %q, error = %q %q; want invalid_request %q", flow.Code, flow.Error, flow.ErrorDesc, tc.description)
			}
			if !strings.HasPrefix(flow.Location.String(), redirectURI+"?") || flow.State != "merge-state" || flow.Iss != f.tk.Issuer {
				t.Errorf("answer at %s, want the query of %s with state and iss", flow.Location, redirectURI)
			}

			after, err := f.tk.Store.Grants().Find(t.Context(), grantID)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(after, before) {
				t.Error("the refused merge changed the grant")
			}
			for _, event := range []string{"consent.claims_dropped", "consent.details_dropped"} {
				if got := capture.EventsByName(event); len(got) != 0 {
					t.Errorf("%d %s events, want none", len(got), event)
				}
			}
		})
	}
}
