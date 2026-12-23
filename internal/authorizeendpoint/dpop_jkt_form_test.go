package authorizeendpoint_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
)

// A dpop_jkt no proof key can match is refused before the user signs in.
func TestAuthorize_RefusesADPoPJKTThatIsNoThumbprint(t *testing.T) {
	t.Parallel()

	for name, jkt := range map[string]string{
		"longer than a column": strings.Repeat("j", 65),
		"one short":            authorizeCommittedJKT[1:],
		"padded":               authorizeCommittedJKT + "=",
		"standard alphabet":    "+/" + authorizeCommittedJKT[2:],
		"trailing bits set":    authorizeCommittedJKT[:42] + "J",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, func(d *authorizeendpoint.Deps) { d.ExtensionPolicy.DPoPEnabled = true })
			v := goodAuthorizeValues()
			v.Set("dpop_jkt", jkt)
			resp := doAuthorizeGET(t, h, v)
			defer func() { _ = resp.Body.Close() }()
			q := mustParseLocation(t, resp).Query()
			if q.Get("error") != "invalid_request" || q.Get("state") != "state-abc" {
				t.Errorf("error = %q, state = %q; want invalid_request with the state", q.Get("error"), q.Get("state"))
			}
		})
	}
}
