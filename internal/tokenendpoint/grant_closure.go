package tokenendpoint

import (
	"context"
	"net/http"
	"time"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// issuedUnderGrant names what one /token exit issues under a grant: the
// grant, the instant the grant's closure is judged against, and the
// credentials the exit has persisted so far. AccessToken and RefreshToken
// are the wire values; either is empty when nothing of that class was
// persisted yet.
//
// IssuedAt is the issuance instant of the credential the exchange redeemed
// (the code's or the consumed refresh token's CreatedAt), never the
// redemption clock: the store treats a grant as closed for a credential
// iff its issuance is at or before the tombstone's RevokedAt.
//
// Origin is what the grant was recorded for; see [revocation.GrantRecordGone].
// A device_code, CIBA or custom-grant redemption leaves it empty.
type issuedUnderGrant struct {
	GrantID      string
	Origin       store.RefreshTokenOrigin
	IssuedAt     time.Time
	AccessToken  string
	RefreshToken string
}

// refuseIssuanceUnderClosedGrant is the single place the token endpoint
// asks whether a grant is closed to issuance. Every exit that issues under
// an existing grant calls it after its last persistence step, so a
// revocation that completed while the exit was minting — and therefore
// could not see what it persisted — is still honoured; exits may also call
// it before minting to refuse early. On a closed grant, or a substore fault
// that leaves the answer unknown, it retires the credentials named in
// issued and writes the refusal. Only those credentials are retired: the
// grant is reused across authorizations, so a grant-wide teardown here
// would take down credentials issued after the closure.
//
// The check does not depend on the JWT access-token revocation strategy:
// the closure record is about issuance, which every strategy honours.
// Returns true when the exit may proceed; false when a response has been
// written.
func refuseIssuanceUnderClosedGrant(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	issued issuedUnderGrant,
	description string,
) bool {
	return checkIssuanceClosure(ctx, w, deps, issued, description) == issuanceOpen
}

// issuanceClosure is what [checkIssuanceClosure] learned about a grant.
type issuanceClosure int

const (
	// issuanceUnknown means a store did not answer.
	issuanceUnknown issuanceClosure = iota
	issuanceOpen
	issuanceClosed
)

// checkIssuanceClosure is [refuseIssuanceUnderClosedGrant] for a caller that
// records why the issuance ended.
func checkIssuanceClosure(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	issued issuedUnderGrant,
	description string,
) issuanceClosure {
	stage := auditevent.StageGrantClosureCheck
	closed, err := revocation.GrantClosedToIssuance(ctx, deps.GrantRevocations, issued.GrantID, issued.IssuedAt)
	if err == nil && !closed {
		stage = auditevent.StageGrantLookup
		closed, err = revocation.GrantRecordGone(ctx, deps.Grants, issued.Origin, issued.GrantID)
	}
	if err == nil && !closed {
		return issuanceOpen
	}
	retireRefusedIssuance(ctx, deps, issued)
	if err != nil {
		// A substore outage is not a revocation; keep it distinguishable for monitoring.
		failToken(ctx, w, deps, stage, err)
		return issuanceUnknown
	}
	endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, description)
	return issuanceClosed
}

// retireRefusedIssuance revokes the credentials an exchange persisted before
// its grant turned out to be closed.
func retireRefusedIssuance(ctx context.Context, deps Deps, issued issuedUnderGrant) {
	ctx, cancel := timex.Detach(ctx, timex.DetachTimeout)
	defer cancel()
	out := grantTeardown(deps, teardownReasonGrantTombstoned).
		Run(ctx, revocation.IssuedCredentials(issued.AccessToken, issued.RefreshToken))
	reportTeardown(ctx, deps, out, auditTokenRevokeFailed, teardownReasonGrantTombstoned, teardownOwner{GrantID: issued.GrantID})
}
