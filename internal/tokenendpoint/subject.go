package tokenendpoint

import (
	"context"
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// teardownReasonSubjectDeprovisioned labels the teardown of a grant
// whose subject the user store no longer knows.
const teardownReasonSubjectDeprovisioned = "subject_deprovisioned"

// lookupLiveSubject resolves the end-user subject a redemption is about
// to mint for; see [revocation.LiveSubject]. A nil [Deps.UserStore] means the
// handler was built without a user directory, and the redemption proceeds with
// a nil user.
func lookupLiveSubject(ctx context.Context, deps Deps, subject string) (*store.User, error) {
	return revocation.LiveSubject(ctx, deps.UserStore, subject)
}

// writeSubjectLookupError answers a failed [lookupLiveSubject]: a
// deprovisioned subject is invalid_grant, any other fault is
// server_error so no token is minted on a directory the OP cannot read.
func writeSubjectLookupError(ctx context.Context, w http.ResponseWriter, deps Deps, err error) {
	if errors.Is(err, revocation.ErrSubjectDeprovisioned) {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "grant subject no longer exists")
		return
	}
	failToken(ctx, w, deps, auditevent.StageUserLookup, err)
}

// deprovisionedRedemption describes a redemption refused because its
// subject no longer exists.
type deprovisionedRedemption struct {
	ClientID  string
	Subject   string
	GrantType string
	// GrantID is the grant to tear down; empty when the grant type
	// allocates its grant only at redemption and nothing was issued yet.
	GrantID string
}

// approvalLeftOpen reports whether err, the answer to using up the approval of
// in, left it redeemable, and raises the failure if so. An approval that is
// gone or used raises nothing.
func approvalLeftOpen(ctx context.Context, deps Deps, in deprovisionedRedemption, stage auditevent.FailureStage, err error) bool {
	if err == nil || errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, store.ErrAlreadyConsumed) || errors.Is(err, store.ErrConflict) {
		return false
	}
	extras := auditevent.FailureExtras(stage, false)
	extras["surface"] = teardownReasonSubjectDeprovisioned + "_approval"
	extras["grant_type"] = in.GrantType
	audit.EmitDetached(ctx, deps.audit(), audit.Event{
		Name:     auditTokenRevokeFailed,
		Level:    audit.LevelError,
		Message:  "the approval of a subject that no longer exists was not used up",
		ActorID:  in.Subject,
		ClientID: in.ClientID,
		Extras:   extras,
		Cause:    err,
	})
	return true
}

// retireDeprovisionedGrant tears the refused redemption's grant down
// through the shared [revocation.Revoker] and records the refusal. The
// teardown is best-effort: the client is owed invalid_grant either way.
// token.revoked is raised only when every rung ran; one that did not
// raises the event every other teardown on this endpoint does.
func retireDeprovisionedGrant(ctx context.Context, deps Deps, in deprovisionedRedemption) {
	ctx, cancel := timex.Detach(ctx, timex.DetachTimeout)
	defer cancel()
	if in.GrantID != "" {
		out := grantTeardown(deps, teardownReasonSubjectDeprovisioned).Run(ctx, revocation.WholeGrant(in.GrantID))
		reportTeardown(ctx, deps, out, auditTokenRevokeFailed, teardownReasonSubjectDeprovisioned,
			teardownOwner{ClientID: in.ClientID, Subject: in.Subject, GrantID: in.GrantID})
		if !out.Complete() {
			return
		}
	}
	extras := map[string]any{
		"surface":    teardownReasonSubjectDeprovisioned,
		"grant_type": in.GrantType,
	}
	if in.GrantID != "" {
		extras["grant_id"] = in.GrantID
	}
	audit.EmitDetached(ctx, deps.audit(), audit.Event{
		Name:     auditTokenRevoked,
		Level:    audit.LevelWarn,
		Message:  "redemption refused: grant subject no longer exists",
		ActorID:  in.Subject,
		ClientID: in.ClientID,
		Extras:   extras,
	})
}
