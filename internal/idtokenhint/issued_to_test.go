package idtokenhint_test

import (
	"encoding/json"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/idtokenhint"
)

func TestClaims_IssuedTo(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, aud, azp, client string
		want                   bool
	}{
		{"sole audience", `"rp"`, "", "rp", true},
		{"one of several", `["rp","api"]`, "", "rp", true},
		{"azp names the client", `["rp","api"]`, "rp", "rp", true},
		{"azp names another audience", `["rp","other"]`, "other", "rp", false},
		{"azp without the audience", `"other"`, "rp", "rp", false},
		{"not an audience", `"other"`, "", "rp", false},
		{"no audience", ``, "", "rp", false},
		{"no client", `"rp"`, "", "", false},
		{"audience of the wrong type", `{"rp":true}`, "", "rp", false},
	} {
		claims := idtokenhint.Claims{Audience: json.RawMessage(tc.aud), AZP: tc.azp}
		if got := claims.IssuedTo(tc.client); got != tc.want {
			t.Errorf("%s: IssuedTo(%q) = %t, want %t", tc.name, tc.client, got, tc.want)
		}
	}
}
