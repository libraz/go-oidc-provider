package authorizeendpoint

import (
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/claimsconsent"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// consentAlreadyCovered reports whether the cached grant fully covers
// what this request would ask the user to approve. It is the single
// predicate behind both consent gates: the dispatcher's needConsent
// flag and the pre-marking of the built-in consent interaction in
// [initialInteractionsRun]. Keeping one predicate is what stops the
// two from disagreeing — a request the matrix routes to a consent
// prompt must never arrive at the orchestrator with consent already
// marked as run, which would hand the RP a code without a ceremony.
//
// Coverage requires all of:
//
//   - The RP did not ask for re-consent (prompt=consent is the RP's
//     explicit override and is never satisfied by a cached grant).
//   - No Grant Management action: create / replace / merge each mutate
//     a specific grant, and the mutation plus its ownership check run
//     in upsertGrant on the interaction path.
//   - A grant exists whose scope set subsumes the requested scope.
//   - Every requested RFC 9396 authorization_details element is already
//     on that grant.
//   - The user consented to every requested claim, or the request forbids
//     asking: under prompt=none a claim without consent is left out, which
//     OIDC Core 1.0 §5.5.1 does not count as an error, while a missing scope
//     leaves nothing to answer the request with.
func consentAlreadyCovered(deps resolved, req *authorize.Request, existing *store.Grant) bool {
	if req == nil || existing == nil {
		return false
	}
	if slices.Contains(req.Prompt, interaction.PromptConsent) {
		return false
	}
	if req.GrantManagementAction != "" {
		return false
	}
	return oidcscope.Subset(req.Scope, existing.Scope) &&
		authorizationDetailsCovered(req.AuthorizationDetails, existing) &&
		(slices.Contains(req.Prompt, interaction.PromptNone) || deps.claimsRule().Covered(req.Claims, existing))
}

// claimsRule is the consent rule for the OIDC Core 1.0 §5.5 claims request.
func (r resolved) claimsRule() claimsconsent.Rule {
	return claimsconsent.Rule{Custom: r.CustomScopeClaims, Scopes: r.Scopes}
}

// authorizationDetailsCovered reports whether every requested RFC 9396
// authorization_details element is already present on the grant. A request
// that introduces a new element is therefore not covered and runs through
// the interaction path, which persists it onto the grant, rather than
// silent-minting a code against a grant whose details do not match — which
// would drop the requested detail from a code the RP believes carries it.
//
// The consent prompt shows the elements ([stampConsentDetails]), but the
// submission answers with approved_scopes only: the elements are approved
// or refused as a whole with the request, so approving the prompt persists
// each one verbatim, whichever scopes the user keeps.
func authorizationDetailsCovered(requested []map[string]any, grant *store.Grant) bool {
	if len(requested) == 0 {
		return true
	}
	if grant == nil {
		return false
	}
	held := authorizationdetails.NewSet(grant.AuthorizationDetails)
	for _, want := range requested {
		if !held.Has(want) {
			return false
		}
	}
	return true
}
