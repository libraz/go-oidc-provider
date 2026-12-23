package scenarios_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// fillerClaims asks at /userinfo for count names of 1000 bytes the user has no
// value for.
func fillerClaims(round, count int) url.Values {
	names := make([]string, count)
	for i := range names {
		name := fmt.Sprintf("filler_%d_%d_", round, i)
		names[i] = `"` + name + strings.Repeat("x", 1000-len(name)) + `":null`
	}
	return url.Values{"claims": {`{"userinfo":{` + strings.Join(names, ",") + `}}`}}
}

// TestScenario_CL_84_ApprovalsBeyondTheLimit approves "tenant" by name, then
// enough other names to push it out of the grant, by ordinary requests and by
// Grant Management merges.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_84_ApprovalsBeyondTheLimit(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		format store.AccessTokenFormat
		merge  bool
	}{
		"JWT":           {store.AccessTokenFormatJWT, false},
		"JWT, merge":    {store.AccessTokenFormatJWT, true},
		"opaque":        {store.AccessTokenFormatOpaque, false},
		"opaque, merge": {store.AccessTokenFormatOpaque, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testApprovalsBeyondTheLimit(t, tc.format, tc.merge)
		})
	}
}

func testApprovalsBeyondTheLimit(t *testing.T, format store.AccessTokenFormat, merge bool) {
	t.Helper()
	f := newClaimsConsentFixture(t, op.WithAccessTokenFormat(format), op.WithGrantManagement(op.GrantManagement{
		Actions: []op.GrantManagementAction{op.GrantActionCreate, op.GrantActionMerge},
	}))
	grantID := ""
	managed := func(v url.Values) url.Values {
		switch {
		case merge && grantID == "":
			v.Set("grant_management_action", string(op.GrantActionCreate))
		case merge:
			v.Set("grant_management_action", string(op.GrantActionMerge))
			v.Set("grant_id", grantID)
		}
		return v
	}
	requireUserinfo := func(step string, tok scenariokit.TokenResponse, tenant bool) {
		t.Helper()
		status, _, info := callUserinfo(t, f.tk, tok.AccessToken)
		if _, got := info["tenant"]; status != http.StatusOK || info["email"] == nil || got != tenant {
			t.Errorf("%s: userinfo = %d %v, want email and tenant released = %t", step, status, info, tenant)
		}
	}

	issued := f.authorize(t, "openid email", managed(claimsMembers("tenant", "email")))
	f.requireClaims(t, "approved", issued, "tenant", "email")
	grantID, _ = issued.Raw["grant_id"].(string)
	pkce := scenariokit.NewPKCEPair("")
	pending := scenariokit.RunCodeFlowWithClient(t, f.tk, f.browser, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: f.rp.ID, RedirectURI: f.rp.RedirectURIs[0], Scope: "openid email", PKCE: pkce, Extra: managed(claimsMembers("tenant", "email")),
	})

	f.authorize(t, "openid", managed(fillerClaims(1, 8)))
	requireUserinfo("within the limit", issued, true)
	f.authorize(t, "openid", managed(fillerClaims(2, 15)))
	requireUserinfo("beyond the limit", issued, false)

	redeemed := scenariokit.ExchangeCode(t, f.tk, scenariokit.ExchangeCodeRequest{
		Code: pending.Code, RedirectURI: f.rp.RedirectURIs[0], Verifier: pkce.Verifier, ClientID: f.rp.ID, ClientSecret: f.secret,
	})
	f.requireClaims(t, "code issued before", redeemed, "email")
	f.requireClaims(t, "refresh token issued before", postRefreshToken(t, f.tk, issued.RefreshToken, f.rp.ID, f.secret), "email")

	f.driver.mu.Lock()
	pages := len(f.driver.listed)
	f.driver.mu.Unlock()
	if !merge { // a merge always asks, so it cannot run silently
		f.requireClaims(t, "silently", f.authorize(t, "openid", silently(claimsMembers("tenant"))))
	}
	again := f.authorize(t, "openid", managed(claimsMembers("tenant")))
	f.requireListed(t, "asked again", pages+1, "tenant")
	f.requireClaims(t, "asked again", again, "tenant")
}

// TestScenario_CL_84_LimitIsPerClient fills the approvals of one client and
// reads the claims of another.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_84_LimitIsPerClient(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	kept := f.authorize(t, "openid", claimsMembers("tenant"))
	id, secret := f.rp.ID, f.secret

	f.rp, f.secret = clRegisterRP(t, f.tk, "rp-many-claims")
	for round := range 3 {
		f.authorize(t, "openid", fillerClaims(round, 15))
	}
	f.requireClaims(t, "the other client", postRefreshToken(t, f.tk, kept.RefreshToken, id, secret), "tenant")
}
