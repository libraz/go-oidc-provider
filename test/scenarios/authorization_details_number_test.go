package scenarios_test

import (
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

func rarAmount(amount string) string {
	return `[{"type":"` + rarType + `","actions":["initiate"],"amount":` + amount + `}]`
}

// TestScenario_RAR_035_NumbersCompareByValue approves one amount and asks
// again with prompt=none, which yields a code only when the grant covers it.
func TestScenario_RAR_035_NumbersCompareByValue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, approved, asked, wantError string
	}{
		{"trailing zero", "10.50", "10.5", ""},
		{"exponent", "1e2", "100", ""},
		{"another value", "10.50", "10.51", "consent_required"},
		{"integers one double cannot tell apart", "9007199254740992", "9007199254740993", "consent_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tk := rarProvider(t)
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatalf("cookiejar: %v", err)
			}
			browser := tk.HTTPClient(jar)
			ask := func(amount string, extra url.Values) scenariokit.CodeFlowResult {
				extra.Set("authorization_details", rarAmount(amount))
				return scenariokit.RunCodeFlowWithClient(t, tk, browser, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
					ClientID: rarClientID, RedirectURI: rarCallback, Scope: "openid",
					PKCE: scenariokit.NewPKCEPair(""), Extra: extra,
				})
			}
			if first := ask(tc.approved, url.Values{}); first.Code == "" {
				t.Fatalf("first request: %+v", first)
			}
			silent := ask(tc.asked, url.Values{"prompt": {"none"}})
			if silent.Error != tc.wantError || (silent.Code != "") != (tc.wantError == "") {
				t.Errorf("prompt=none: %+v, want error %q", silent, tc.wantError)
			}
		})
	}
}

// TestScenario_RAR_035_UnstorableNumberRejected covers numbers that are
// neither a signed 64-bit integer nor the shortest decimal of a double.
func TestScenario_RAR_035_UnstorableNumberRejected(t *testing.T) {
	t.Parallel()
	for _, amount := range []string{"9223372036854775809", "18446744073709551615", "1e400", "0.12345678901234567890123"} {
		t.Run(amount, func(t *testing.T) {
			t.Parallel()
			flow, _ := rarAuthorize(t, rarProvider(t), rarAmount(amount))
			if flow.Code != "" || flow.Error != "invalid_authorization_details" {
				t.Errorf("flow=%+v want invalid_authorization_details and no code", flow)
			}
		})
	}
}

// TestScenario_RAR_035_ExpandedNumbersCountTowardsTheLimit sends 16 KB of a
// number that PostgreSQL writes in 326 characters.
func TestScenario_RAR_035_ExpandedNumbersCountTowardsTheLimit(t *testing.T) {
	t.Parallel()
	tiny := "[" + strings.TrimSuffix(strings.Repeat("5e-324,", 2300), ",") + "]"
	flow, _ := rarAuthorize(t, rarProvider(t), rarAmount(tiny))
	if flow.Code != "" || flow.Error != "invalid_request" {
		t.Errorf("flow=%+v want invalid_request and no code", flow)
	}
}
