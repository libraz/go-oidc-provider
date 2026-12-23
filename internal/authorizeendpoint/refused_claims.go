package authorizeendpoint

import (
	"strings"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/userclaims"
)

// dropRefusedClaims removes from the OIDC Core 1.0 §5.5 claims request every
// claim that a scope the user refused releases, unless an approved scope
// releases it too. The code, its tokens and the grant all copy the request
// from here.
func dropRefusedClaims(req *authorize.Request, intent *authorize.CompletionIntent, custom map[string][]string) {
	if req.Claims == nil || len(intent.DeclinedScope) == 0 {
		return
	}
	refused := userclaims.ScopeClaimNames(intent.DeclinedScope, custom)
	approved := userclaims.ScopeClaimNames(intent.GrantScope, custom)
	keep := func(specs map[string]authorize.ClaimSpec) map[string]authorize.ClaimSpec {
		out := make(map[string]authorize.ClaimSpec, len(specs))
		for name, spec := range specs {
			// "name#ja" is the claim "name" in one language (OIDC Core §5.2).
			base, _, _ := strings.Cut(name, "#")
			_, isRefused := refused[base]
			_, isApproved := approved[base]
			if !isRefused || isApproved {
				out[name] = spec
			}
		}
		return out
	}
	req.Claims = &authorize.ClaimsRequest{IDToken: keep(req.Claims.IDToken), UserInfo: keep(req.Claims.UserInfo)}
}
