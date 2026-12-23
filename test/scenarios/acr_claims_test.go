package scenarios_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const unmetACR = "urn:example:acr:unmet"

// acrRequest asks for the acr claim in the ID Token with spec.
func acrRequest(t *testing.T, spec map[string]any) url.Values {
	t.Helper()
	return claimsRequestExtra(t, map[string]any{"id_token": map[string]any{"acr": spec}})
}

// sessionACR is the acr the sign-in of f reached.
func sessionACR(t *testing.T, f *clSignedIn) string {
	t.Helper()
	acr, _ := scenariokit.DecodeJWSClaims(t, f.idToken)["acr"].(string)
	if acr == "" {
		t.Fatal("the sign-in reported no acr")
	}
	return acr
}

// TestScenario_CL_40_EssentialACRSingleValueSatisfied asks for the acr the
// session has.
//
// Spec: OIDC Core 1.0 §5.5.1.1.
func TestScenario_CL_40_EssentialACRSingleValueSatisfied(t *testing.T) {
	t.Parallel()
	f := clSignIn(t, "public")
	f.requireServed(t, f.silent(t, acrRequest(t, map[string]any{"essential": true, "value": sessionACR(t, f)})))
}

// TestScenario_CL_41_EssentialACRValuesArraySatisfied lists the acr the
// session has after one it does not have.
//
// Spec: OIDC Core 1.0 §5.5.1.1.
func TestScenario_CL_41_EssentialACRValuesArraySatisfied(t *testing.T) {
	t.Parallel()
	f := clSignIn(t, "public")
	f.requireServed(t, f.silent(t, acrRequest(t, map[string]any{
		"essential": true, "values": []string{unmetACR, sessionACR(t, f)},
	})))
}

// TestScenario_CL_42_EssentialACRUnsatisfiedPromptNone asks for an acr the
// session does not have, in both forms.
//
// Spec: OIDC Core 1.0 §5.5.1.1, §3.1.2.6.
func TestScenario_CL_42_EssentialACRUnsatisfiedPromptNone(t *testing.T) {
	t.Parallel()
	f := clSignIn(t, "public")
	for name, spec := range map[string]map[string]any{
		"value":  {"essential": true, "value": unmetACR},
		"values": {"essential": true, "values": []string{unmetACR}},
	} {
		clRequireError(t, name, f.silent(t, acrRequest(t, spec)), "interaction_required")
	}
}

// TestScenario_CL_43_InvalidACRValuesTypeRejected sends a string where the
// request takes an array.
//
// Spec: OIDC Core 1.0 §5.5.1.
func TestScenario_CL_43_InvalidACRValuesTypeRejected(t *testing.T) {
	t.Parallel()
	f := clSignIn(t, "public")
	status, body := clAuthorizeBadClaims(t, f.tk, f.rp, `{"id_token":{"acr":{"essential":true,"values":"urn:x"}}}`)
	if status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Errorf("status = %d, body = %v; want 400 invalid_request", status, body)
	}
}

// TestScenario_CL_44_VoluntaryACRMissAllowed asks for an acr the session does
// not have without marking it essential.
//
// Spec: OIDC Core 1.0 §5.5.1.1.
func TestScenario_CL_44_VoluntaryACRMissAllowed(t *testing.T) {
	t.Parallel()
	f := clSignIn(t, "public")
	f.requireServed(t, f.silent(t, acrRequest(t, map[string]any{"values": []string{unmetACR}})))
}
