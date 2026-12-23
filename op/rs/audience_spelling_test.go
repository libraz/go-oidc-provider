package rs_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/rs"
)

// The OP puts the canonical form of a resource in "aud", so every spelling of
// the same resource accepts the token and no other resource does.
func TestVerifier_ComparesTheCanonicalAudience(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const orders = "https://api.example.com/orders"
	for _, tc := range []struct {
		configured, aud string
		ok              bool
	}{
		{orders, orders, true},
		{orders + "/", orders, true},
		{"HTTPS://API.example.com/orders", orders, true},
		{"https://api.example.com:443/orders", orders, true},
		{"https://api.example.com/%6Frders", orders, true},
		{"https://api.example.com", "https://api.example.com", true},
		{"https://api.example.com/", "https://api.example.com", true},
		{"https://api.example.com/日本", "https://api.example.com/%E6%97%A5%E6%9C%AC", true},
		{"https://api.example.com/%E6%97%A5%E6%9C%AC", "https://api.example.com/%E6%97%A5%E6%9C%AC", true},
		{"https://api.example.com/%e6%97%a5%e6%9c%ac", "https://api.example.com/%E6%97%A5%E6%9C%AC", true},
		{"https://日本.example.com/a", "https://%E6%97%A5%E6%9C%AC.example.com/a", true},
		{"https://api.example.com/a%2Fb", "https://api.example.com/a%2Fb", true},
		{"https://api.example.com/a%2fb", "https://api.example.com/a%2Fb", true},
		{"https://api.example.com/a?x=%20日", "https://api.example.com/a?x=%20日", true},
		{`https://api.example.com/a"b`, "https://api.example.com/a%22b", true},
		{orders, orders + "/", true},
		{"orders-api", "orders-api", true},

		{"https://api.example.com/a%2Fb", "https://api.example.com/a/b", false},
		{"https://api.example.com/a/b", "https://api.example.com/a%2Fb", false},
		{"https://api.example.com:8443/orders", orders, false},
		{"http://api.example.com/orders", orders, false},
		{"https://api.example.com/Orders", orders, false},
		{"https://api.example.com/orders/1", orders, false},
		{"https://api.example.com/orders?x=1", orders, false},
		{"orders-api", "Orders-API", false},
		{"orders-api", "orders-api/", false},
		{orders, orders + "#f", false},
		{orders, "https://api.example.com@evil.example/orders", false},
	} {
		t.Run(tc.configured+" "+tc.aud, func(t *testing.T) {
			t.Parallel()
			cfg := f.config()
			cfg.Audience = tc.configured
			v, err := rs.New(cfg)
			if err != nil {
				t.Fatalf("rs.New: %v", err)
			}
			raw := f.token(t, func(c map[string]any) { c["aud"] = []string{"https://other.example.com", tc.aud} })
			_, err = v.Verify(newRequest(t, "Bearer", raw))
			if tc.ok {
				if err != nil {
					t.Errorf("Verify: %v", err)
				}
				return
			}
			wantError(t, err, http.StatusUnauthorized, "invalid_token")
		})
	}
}

// Such a value never equals an audience, so a verifier with it would refuse
// every token.
func TestNew_RefusesAnAudienceThatMatchesNoToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for value, want := range map[string]string{
		"https://api.example.com/a#f":     "fragment",
		"https://api.example.com/a#":      "fragment",
		"https://user@api.example.com/a":  "userinfo",
		"https://u:p@api.example.com/a":   "userinfo",
		"https://api.example.com@evil.ex": "userinfo",
	} {
		cfg := f.config()
		cfg.Audience = value
		if _, err := rs.New(cfg); err == nil || !strings.Contains(err.Error(), "Config.Audience") || !strings.Contains(err.Error(), want) {
			t.Errorf("Audience %q: err = %v, want Config.Audience refused for its %s", value, err, want)
		}
	}
}
