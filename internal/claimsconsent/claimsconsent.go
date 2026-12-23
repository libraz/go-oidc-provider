// Package claimsconsent decides which claims an OIDC Core 1.0 §5.5 "claims"
// request may release. A claim needs the user's consent: a scope the user
// approved releases it, or the user approved it by name. /authorize asks for
// what is missing, and the token and UserInfo endpoints release by the same
// rules.
//
// A scope that releases "name" also releases "name#ja", the same claim in one
// language (OIDC Core 1.0 §5.2); an approval by name covers that exact name.
// The claims the OP issues itself ("sub", "acr", ...) need no consent and stay
// in every request.
package claimsconsent

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/internal/userclaims"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Rule holds the scopes of the OP the decisions depend on.
type Rule struct {
	// Custom maps a custom scope to the claims it releases.
	Custom map[string][]string

	// Scopes is the registry /authorize admits scopes by.
	Scopes *scoperegistry.Registry
}

// Permitted drops the claims client may not ask for: those that scopes of the
// OP release, none of which client may request. A claim no scope releases has
// nothing to register for and stays.
func (r Rule) Permitted(req *authorize.ClaimsRequest, client *store.Client) *authorize.ClaimsRequest {
	if req == nil {
		return nil
	}
	known := userclaims.ClaimScopes(r.Custom)
	open := slices.DeleteFunc(slices.Clone(known), func(scope string) bool {
		return client == nil || authorize.ScopePermitted(client, r.Scopes, scope) != nil
	})
	released := userclaims.ScopeClaimNames(known, r.Custom)
	permitted := userclaims.ScopeClaimNames(open, r.Custom)
	return keep(req, func(name string) bool {
		return !released.Cover(name) || permitted.Cover(name)
	})
}

// Named returns, sorted, the claims of req that need an approval by name when
// scopes are requested with it: those no scope of scopes releases.
func (r Rule) Named(req *authorize.ClaimsRequest, scopes []string) []string {
	if req == nil {
		return nil
	}
	released := userclaims.ScopeClaimNames(scopes, r.Custom)
	var out []string
	for _, member := range []map[string]authorize.ClaimSpec{req.IDToken, req.UserInfo} {
		for name := range member {
			if !released.Cover(name) && !tokens.IsIDTokenReservedClaim(name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Covered reports whether the consent on g covers every claim of req.
func (r Rule) Covered(req *authorize.ClaimsRequest, g *store.Grant) bool {
	approved := setOf(authorize.ApprovedClaims(g.Claims))
	return !slices.ContainsFunc(r.Named(req, g.Scope), func(name string) bool { return !approved[name] })
}

// Held returns the claims of req the consent on g covers. A nil g holds none.
func (r Rule) Held(req *authorize.ClaimsRequest, g *store.Grant) *authorize.ClaimsRequest {
	if g == nil {
		return r.Consented(req, nil, nil)
	}
	return r.Consented(req, g.Scope, authorize.ApprovedClaims(g.Claims))
}

// Consented returns the claims of req that scopes release or approved names.
func (r Rule) Consented(req *authorize.ClaimsRequest, scopes, approved []string) *authorize.ClaimsRequest {
	if req == nil {
		return nil
	}
	released, named := userclaims.ScopeClaimNames(scopes, r.Custom), setOf(approved)
	return keep(req, func(name string) bool {
		return released.Cover(name) || named[name]
	})
}

// maxApprovedBytes bounds the names one grant holds, as [Size] counts them,
// unless one request alone names more.
const maxApprovedBytes = 16 * 1024

// Amend returns the names approved holds after a consent: a declined scope
// takes back the claims it releases unless a kept scope releases them too, and
// added follows as the newest. Beyond the size limit the oldest names go; they
// are asked for again when a client next requests them. The count returned is
// the names that went that way.
func (r Rule) Amend(approved, declined, kept, added []string) ([]string, int) {
	refused := userclaims.ScopeClaimNames(declined, r.Custom)
	released := userclaims.ScopeClaimNames(kept, r.Custom)
	again := setOf(added)
	out := make([]string, 0, len(approved)+len(added))
	for _, name := range approved {
		if (!refused.Cover(name) || released.Cover(name)) && !again[name] {
			out = append(out, name)
		}
	}
	out = append(out, added...)
	dropped := 0
	for size := Size(out); size > maxApprovedBytes && dropped < len(out)-len(added); dropped++ {
		size -= Size(out[dropped : dropped+1])
	}
	return out[dropped:], dropped
}

func setOf(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}

// Size is the room names take in a grant record, which holds them as JSON. It
// counts "<", ">" and "&" at the six bytes some stores write them in.
func Size(names []string) int {
	var stored bytes.Buffer
	enc := json.NewEncoder(&stored)
	for _, name := range names {
		// A string always encodes. The newline after it counts as its comma.
		_ = enc.Encode(name)
	}
	return stored.Len()
}

// keep returns req with the claims of the OP and those want admits.
func keep(req *authorize.ClaimsRequest, want func(string) bool) *authorize.ClaimsRequest {
	filter := func(in map[string]authorize.ClaimSpec) map[string]authorize.ClaimSpec {
		out := make(map[string]authorize.ClaimSpec, len(in))
		for name, spec := range in {
			if tokens.IsIDTokenReservedClaim(name) || want(name) {
				out[name] = spec
			}
		}
		return out
	}
	return &authorize.ClaimsRequest{IDToken: filter(req.IDToken), UserInfo: filter(req.UserInfo)}
}
