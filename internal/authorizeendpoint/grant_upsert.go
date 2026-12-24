package authorizeendpoint

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/claimsconsent"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// scopeDecision is what the ceremony decided about scope. The
// distinction the type exists to carry is "the user answered" versus
// "no ceremony ran": an approval of nothing and an absent ceremony
// both leave the approved set empty, and only the latter may fall back
// to the full requested set.
type scopeDecision struct {
	// answered reports that a consent-shaped Interaction returned a
	// scope decision during this attempt.
	answered bool

	// presented is the scope set the ceremony put in front of the
	// user. The ceremony is authoritative over exactly these names:
	// scopes outside the set were never up for review and must not be
	// touched.
	presented []string

	// approved is the subset the user accepted.
	approved []string
}

// resolveScopeDecision reads the ceremony's verdict off the terminal
// Result and the orchestrator state.
func resolveScopeDecision(authnState authn.State, result interaction.Result, requested []string) scopeDecision {
	if !authnState.ScopeApprovalRecorded {
		return scopeDecision{}
	}
	presented := authnState.RequestedScopes
	if len(presented) == 0 {
		presented = requested
	}
	return scopeDecision{
		answered:  true,
		presented: append([]string(nil), presented...),
		approved:  append([]string(nil), result.Scope...),
	}
}

// grantScope picks the scope slice the authorize-code mint records into
// the grant and the authorization code. An answered ceremony wins
// outright — including when it approved nothing. The fallback to the
// requested set applies only to chains that ran no consent screen
// (existing grant covered, or the embedder suppressed consent).
func (d scopeDecision) grantScope(requested []string) []string {
	if d.answered {
		return append([]string(nil), d.approved...)
	}
	return append([]string(nil), requested...)
}

// declined is the set the ceremony presented and the user did not
// approve. It is what a grant amendment removes.
func (d scopeDecision) declined() []string {
	if !d.answered {
		return nil
	}
	out := make([]string, 0, len(d.presented))
	for _, s := range d.presented {
		if !slices.Contains(d.approved, s) {
			out = append(out, s)
		}
	}
	return out
}

// grantUpsert collects the inputs upsertGrant needs. The struct exists
// so the helper stays under the linter's parameter limit and so future
// fields (e.g., per-claim consent payload) can be added without
// churning the call site.
type grantUpsert struct {
	Subject  string
	ClientID string
	Scope    []string
	AuthTime time.Time
	ACR      string
	AMR      []string

	// MustCover is the request the stored grant has to cover already, set when
	// that grant is the only consent there is. The ordinary upsert then returns
	// [errTerminalConsentUncovered] instead of recording a consent nobody gave.
	MustCover *authorize.Request

	// DeclinedScope is the set a consent ceremony presented and the
	// user refused. The ordinary upsert removes these names from the
	// reused grant, which is the only thing that makes a withdrawal
	// observable: leaving them on the record means the next request
	// for the same scope is reported as already consented and is
	// served without a ceremony. Empty for every non-consent-driven
	// call (silent re-stamp, first-party auto-grant), which keeps
	// those paths widen-only as before.
	DeclinedScope []string

	// Claims is the parsed OIDC Core 1.0 §5.5 "claims" request
	// parameter as carried by the authorize / PAR request. The
	// upsertGrant helper persists it onto the grant record so the
	// userinfo and id_token issuance paths can honour the requested
	// claim projection. Nil means the request had no claims parameter, and
	// leaves the recorded one; empty means the user refused every claim it
	// named, and erases it.
	Claims *authorize.ClaimsRequest

	// ApprovedClaims is the claims this authorization approves by name.
	ApprovedClaims []string

	// AuthorizationDetails is the validated RFC 9396 authorization_details
	// the request carried. upsertGrant persists it verbatim so the token
	// endpoint and introspection can echo it. Nil leaves the grant's
	// existing details untouched on the refresh path.
	AuthorizationDetails []map[string]any

	// GMAction is the Grant Management draft action ("create" / "replace"
	// / "merge") or empty for the ordinary (non-GM) upsert. GMGrantID is
	// the targeted grant for replace / merge.
	GMAction   string
	GMGrantID  string
	NewGrantID string

	Now time.Time
}

// errGrantNotOwned signals a Grant Management replace / merge referenced a
// grant_id that does not resolve to a grant owned by the authenticated
// (subject, client). The caller maps it to the OAuth invalid_grant wire
// error. Keeping it distinct from a store fault prevents a cross-subject
// or cross-client grant from being mutated.
var errGrantNotOwned = errors.New("authorizeendpoint: grant_id not owned by subject/client")

// errGrantDetailsTooLarge signals a merge whose authorization_details would
// pass [authorizationdetails.MaxGrantBytes]. The caller maps it to invalid_request.
var errGrantDetailsTooLarge = errors.New("authorizeendpoint: merged authorization_details exceed the limit of a grant")

// errGrantClaimsTooLarge is the same for the claims approved by name, whose
// limit [claimsconsent.Rule.Amend] keeps.
var errGrantClaimsTooLarge = errors.New("authorizeendpoint: merged claims exceed the limit of a grant")

// grantDrops counts what a write took from a grant to keep it within its
// limits.
type grantDrops struct {
	details int // authorization_details elements
	claims  int // claims approved by name
}

// upsertGrant ensures a grant exists for (subject, clientID) covering
// at least the supplied scope. The auth context (AuthTime, ACR, AMR) is
// refreshed on every call that resolved one, so the persisted record
// always reflects the authentication backing the authorization; OIDC
// Core 1.0 §12 requires refresh-token-derived id_tokens to carry the
// same acr/amr as the originating authentication, and the library reads
// them back through the grant on every token issuance.
//
// The caller audits the drops returned once the write is durable.
func upsertGrant(
	ctx context.Context,
	deps resolved,
	in grantUpsert,
) (*store.Grant, grantDrops, error) {
	switch in.GMAction {
	case gmActionReplace, gmActionMerge:
		return mutateManagedGrant(ctx, deps, in)
	case gmActionCreate:
		g, err := createGrant(ctx, deps, in)
		return g, grantDrops{}, err
	default:
		return reuseOrCreateGrant(ctx, deps, in)
	}
}

// codeAuthorizationDetails is the authorization_details a code records:
// what this request granted, or the grant's resulting set after a Grant
// Management replace / merge, which address the grant as a unit. The
// shared grant's union is never copied onto an ordinary code, so details
// granted by one authorization do not reach another's tokens.
func codeAuthorizationDetails(req *authorize.Request, g *store.Grant) []map[string]any {
	switch req.GrantManagementAction {
	case gmActionReplace, gmActionMerge:
		return authorize.CloneAuthorizationDetails(g.AuthorizationDetails)
	default:
		return authorize.CloneAuthorizationDetails(req.AuthorizationDetails)
	}
}

// reuseOrCreateGrant is the ordinary (non-Grant-Management) path: it
// amends the existing (subject, client) grant, and mints one only when
// the subject has none for this client.
//
// Amending covers the widening case as well as the covered one. A
// repeat authorization asking for more than the record holds used to
// mint a second grant carrying the union, which left the superseded
// record — and its live refresh chain — behind with nothing reaping it:
// the consent screen shows one relationship, so a second row is a
// grant the user cannot see and cannot revoke. Grant Management's
// create action still mints per authorization, but it reaches
// [createGrant] through [upsertGrant] rather than through here, so the
// addressable-unit semantics that action promises are unaffected.
//
// When the call comes from an answered consent ceremony
// ([grantUpsert.DeclinedScope] non-empty) the record is first narrowed:
// the ceremony is authoritative over the names it presented, so a scope
// the user unticked leaves the record before the union re-adds what was
// approved.
func reuseOrCreateGrant(ctx context.Context, deps resolved, in grantUpsert) (*store.Grant, grantDrops, error) {
	now := in.Now.UTC()
	existing, err := findGrantOf(ctx, deps.Grants, in.Subject, in.ClientID)
	if errors.Is(err, store.ErrNotFound) {
		if in.MustCover != nil {
			return nil, grantDrops{}, errTerminalConsentUncovered
		}
		g, err := createGrant(ctx, deps, in)
		return g, grantDrops{}, err
	}
	if err != nil {
		return nil, grantDrops{}, err
	}
	// Judged on the read the write below amends: a second read could answer
	// differently on a store that locks nothing it reads.
	if in.MustCover != nil && !consentAlreadyCovered(deps, in.MustCover, existing) {
		return nil, grantDrops{}, errTerminalConsentUncovered
	}
	if len(in.DeclinedScope) > 0 {
		existing.Scope = removeScopes(existing.Scope, in.DeclinedScope)
	}
	existing.Scope = oidcscope.Union(existing.Scope, in.Scope)
	existing.UpdatedAt = now
	stampReusedGrantAuthContext(existing, in)
	drops := grantDrops{claims: amendGrantClaims(deps, existing, authorize.ApprovedClaims(existing.Claims), in)}
	if in.AuthorizationDetails != nil {
		existing.AuthorizationDetails = appendAuthorizationDetails(
			existing.AuthorizationDetails,
			in.AuthorizationDetails,
		)
	}
	drops.details = trimGrantDetails(existing, in.AuthorizationDetails)
	if err := deps.Grants.Save(ctx, existing); err != nil {
		return nil, grantDrops{}, fmt.Errorf("authorizeendpoint: refresh grant: %w", err)
	}
	return existing, drops, nil
}

// stampReusedGrantAuthContext refreshes the reused grant's
// authentication context.
//
// A context that names nothing at all is not written through. Every
// token later minted from the grant — a refresh-issued id_token, an
// introspection response — reads acr / amr / auth_time back off the
// record, so replacing a recorded authentication with "no
// authentication" would degrade the whole remaining lifetime of the
// grant rather than just the response in hand. Callers resolve a real
// context for every exit that reaches here, which makes this a floor
// rather than a branch with semantics of its own.
func stampReusedGrantAuthContext(g *store.Grant, in grantUpsert) {
	if in.AuthTime.IsZero() && in.ACR == "" && len(in.AMR) == 0 {
		return
	}
	g.AuthTime = in.AuthTime
	g.ACR = in.ACR
	g.AMR = append(g.AMR[:0:0], in.AMR...)
}

// findGrantOf returns the grant subject gave clientID, or [store.ErrNotFound].
// The grant of another subject or client is not found, nor is a nil record, see
// [lookup.Exact]. A grant without an ID is a fault of the store.
func findGrantOf(ctx context.Context, grants store.GrantStore, subject, clientID string) (*store.Grant, error) {
	g, err := lookup.Exact(ctx, subject, func(ctx context.Context, subject string) (*store.Grant, error) {
		g, err := grants.FindBySubjectClient(ctx, subject, clientID)
		if err == nil && g != nil && g.ClientID != clientID {
			return nil, store.ErrNotFound
		}
		return g, err
	}, func(g *store.Grant) string { return g.Subject })
	if err != nil {
		return nil, fmt.Errorf("authorizeendpoint: find grant of subject and client: %w", err)
	}
	if g.ID == "" {
		return nil, errors.New("authorizeendpoint: the store returned a grant without an ID")
	}
	return g, nil
}

// createGrant mints a brand-new grant. Grant Management's create action
// uses it directly (a fresh grant_id every time, never reusing an
// existing record), and the ordinary path falls back to it when no
// reusable grant exists.
func createGrant(ctx context.Context, deps resolved, in grantUpsert) (*store.Grant, error) {
	now := in.Now.UTC()
	grantID := in.NewGrantID
	if grantID == "" {
		var err error
		grantID, err = keys.RandomBase64URL(uidByteLength)
		if err != nil {
			return nil, err
		}
	}
	g := &store.Grant{
		ID:                   grantID,
		Subject:              in.Subject,
		ClientID:             in.ClientID,
		Scope:                append([]string(nil), in.Scope...),
		AuthTime:             in.AuthTime,
		ACR:                  in.ACR,
		AMR:                  append([]string(nil), in.AMR...),
		AuthorizationDetails: authorize.CloneAuthorizationDetails(in.AuthorizationDetails),
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	amendGrantClaims(deps, g, nil, in)
	if err := deps.Grants.Save(ctx, g); err != nil {
		return nil, fmt.Errorf("authorizeendpoint: persist grant: %w", err)
	}
	return g, nil
}

// mutateManagedGrant applies a Grant Management replace / merge to the
// targeted grant_id. It enforces the ownership invariant — the grant MUST
// resolve to one owned by the authenticated (subject, client) — before any
// mutation, returning [errGrantNotOwned] otherwise so a hostile request
// cannot read or rewrite another principal's grant.
func mutateManagedGrant(ctx context.Context, deps resolved, in grantUpsert) (*store.Grant, grantDrops, error) {
	g, err := lookup.Exact(ctx, in.GMGrantID, deps.Grants.Find, func(g *store.Grant) string { return g.ID })
	if errors.Is(err, store.ErrNotFound) {
		return nil, grantDrops{}, errGrantNotOwned
	}
	if err != nil {
		return nil, grantDrops{}, fmt.Errorf("authorizeendpoint: find managed grant: %w", err)
	}
	if g.ClientID != in.ClientID || g.Subject != in.Subject {
		return nil, grantDrops{}, errGrantNotOwned
	}
	var drops grantDrops
	switch in.GMAction {
	case gmActionReplace:
		g.Scope = append([]string(nil), in.Scope...)
		amendGrantClaims(deps, g, nil, in)
		g.AuthorizationDetails = authorize.CloneAuthorizationDetails(in.AuthorizationDetails)
	case gmActionMerge:
		if drops.claims, err = mergeIntoGrant(deps, g, in); err != nil {
			return nil, grantDrops{}, err
		}
	}
	stampReusedGrantAuthContext(g, in)
	g.UpdatedAt = in.Now.UTC()
	drops.details = trimGrantDetails(g, in.AuthorizationDetails)
	if err := deps.Grants.Save(ctx, g); err != nil {
		return nil, grantDrops{}, fmt.Errorf("authorizeendpoint: replace/merge grant: %w", err)
	}
	return g, drops, nil
}

// mergeIntoGrant adds what in approves to g and returns how many approved names
// went to the limit of a grant. It refuses an addition that would take a name or
// an element g holds away.
func mergeIntoGrant(deps resolved, g *store.Grant, in grantUpsert) (int, error) {
	g.Scope = oidcscope.Union(g.Scope, in.Scope)
	approved := authorize.ApprovedClaims(g.Claims)
	dropped := amendGrantClaims(deps, g, approved, in)
	addsClaim := !oidcscope.Subset(in.ApprovedClaims, approved)
	if addsClaim && dropped > 0 {
		return 0, errGrantClaimsTooLarge
	}
	held := appendAuthorizationDetails(g.AuthorizationDetails, nil)
	merged := appendAuthorizationDetails(held, in.AuthorizationDetails)
	if (addsClaim || len(merged) > len(held)) && !authorizationdetails.WithinGrantLimit(merged, approvedClaimsSize(g)) {
		return 0, errGrantDetailsTooLarge
	}
	g.AuthorizationDetails = merged
	return dropped, nil
}

// amendGrantClaims records on g the claims in approves, on top of approved, the
// names g keeps from before, and in's claims request. A request that names no
// claims parameter keeps the recorded one. Either way the record names only
// claims the consent on g covers, so a refusal erases what it held. It reads
// g.Scope, which the caller has amended, and returns how many names of approved
// went to the limit of a grant.
func amendGrantClaims(deps resolved, g *store.Grant, approved []string, in grantUpsert) int {
	approved, dropped := deps.claimsRule().Amend(approved, in.DeclinedScope, in.Scope, in.ApprovedClaims)
	request := in.Claims
	if request == nil {
		request = authorize.DecodeClaimsFromGrant(g.Claims)
	}
	g.Claims = authorize.EncodeGrantClaims(g.Claims, deps.claimsRule().Consented(request, g.Scope, approved), approved)
	return dropped
}

// approvedClaimsSize is what the approved claims of g take from the size
// limit it shares with the authorization_details.
func approvedClaimsSize(g *store.Grant) int {
	return claimsconsent.Size(authorize.ApprovedClaims(g.Claims))
}

// trimGrantDetails brings the grant's authorization_details within the limit
// of a grant, oldest by position first, and returns the number dropped. The
// elements of the current request stay.
func trimGrantDetails(g *store.Grant, requested []map[string]any) int {
	kept, dropped := authorizationdetails.TrimToGrantLimit(g.AuthorizationDetails, approvedClaimsSize(g), authorizationdetails.NewSet(requested).Has)
	g.AuthorizationDetails = kept
	return dropped
}

// removeScopes returns base without any element of drop, preserving
// base's order.
func removeScopes(base, drop []string) []string {
	if len(drop) == 0 {
		return base
	}
	out := make([]string, 0, len(base))
	for _, s := range base {
		if !slices.Contains(drop, s) {
			out = append(out, s)
		}
	}
	return out
}

// appendAuthorizationDetails merges the existing and new
// authorization_details for a Grant Management merge. Elements are
// copied in canonical spelling, so the persisted grant does not alias the
// request's maps, and of equal elements the first alone stays, including duplicates base holds.
func appendAuthorizationDetails(base, add []map[string]any) []map[string]any {
	held := make(authorizationdetails.Set, len(base)+len(add))
	out := make([]map[string]any, 0, len(base)+len(add))
	for _, elems := range [][]map[string]any{base, add} {
		for _, el := range authorizationdetails.Canonical(elems) {
			if held.Add(el) {
				out = append(out, el)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
