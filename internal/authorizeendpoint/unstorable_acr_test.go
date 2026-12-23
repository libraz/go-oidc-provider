package authorizeendpoint_test

import (
	"context"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// echoACRPolicy satisfies whatever acr the client asks for.
type echoACRPolicy struct{ amr []string }

func (p echoACRPolicy) Resolve(_ context.Context, lc op.LoginContext, _ op.AAL) (acr string, amr []string, ok bool) {
	if len(lc.ACRValues) == 0 {
		return "", nil, false
	}
	return lc.ACRValues[0], p.amr, true
}

func (echoACRPolicy) Satisfies(context.Context, string, op.AAL, []op.StepKind) bool { return true }

// A policy may hand back the acr the client asked for. One no store can hold
// is recorded as the level reached instead, with its amr dropped too; the code
// used to depend on the store accepting the value.
func TestEndToEnd_PolicyACRNoStoreHolds(t *testing.T) {
	t.Parallel()
	longest, tooLong := strings.Repeat("a", 255), strings.Repeat("a", 256)
	for name, tc := range map[string]struct {
		requested string
		amr       []string
		want      string
	}{
		"longest":        {longest, []string{"otp"}, longest},
		"acr too long":   {tooLong, []string{"otp"}, bronzeACR},
		"amr with a NUL": {"urn:x", []string{"o\x00tp"}, bronzeACR},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newE2EFlow(t, "rp-echo-acr", testkit.WithOptions(op.WithACRPolicy(echoACRPolicy{amr: tc.amr})))
			values := f.values()
			values.Set("acr_values", tc.requested)
			claims := f.exchange(t, f.completeLogin(t, f.authorize(t, values), "user-echo-acr"))
			if got, _ := claims["acr"].(string); got != tc.want {
				t.Errorf("id_token acr has %d characters, want %q", len(got), tc.want)
			}
			grant, err := f.tk.Store.Grants().FindBySubjectClient(t.Context(), "user-echo-acr", f.rp.ID)
			if err != nil {
				t.Fatalf("FindBySubjectClient: %v", err)
			}
			if grant.ACR != tc.want {
				t.Errorf("grant acr has %d characters, want %q", len(grant.ACR), tc.want)
			}
			if policyAMR := len(grant.AMR) == 1 && grant.AMR[0] == tc.amr[0]; policyAMR != (tc.want == tc.requested) {
				t.Errorf("grant amr = %q beside acr %q", grant.AMR, grant.ACR)
			}
		})
	}
}

// An essential acr is met by the value itself or not at all.
func TestEndToEnd_EssentialPolicyACRNoStoreHolds(t *testing.T) {
	t.Parallel()
	f := newE2EFlow(t, "rp-echo-acr-essential", testkit.WithOptions(op.WithACRPolicy(echoACRPolicy{})))
	values := f.values()
	values.Set("claims", `{"id_token":{"acr":{"essential":true,"value":"`+strings.Repeat("a", 256)+`"}}}`)
	interactionURL := f.interactionURL(f.authorize(t, values))
	step, csrf := f.submitSubject(t, interactionURL, "user-echo-acr")
	defer step.Body.Close()
	resp := completeConsentIfPrompted(t, f.client, interactionURL, f.tk.Issuer, csrf, step)
	defer resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("status %d without a redirect: %v", resp.StatusCode, err)
	}
	if q := loc.Query(); q.Get("error") != "unmet_authentication_requirements" || q.Has("code") {
		t.Errorf("redirect = %.300s, want unmet_authentication_requirements and no code", loc)
	}
}
