package op

import (
	"context"
	"errors"
	"fmt"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/nilcheck"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/ssf"
	"github.com/libraz/go-oidc-provider/op/store"
)

// RevokeSubject revokes every grant the subject holds, for an embedder
// that disables or deprovisions a user. Each grant returned by
// [store.GrantStore.ListBySubject] has its access tokens and refresh
// tokens retired through the same teardown Grant Management revoke,
// /end_session and /revoke use, and its grant record is then deleted.
// A record that is already gone counts as deleted. The teardown runs once
// more after the deletion, for a code /authorize issued meanwhile.
//
// The call revokes the grants it lists at its start. A sign-in that completes
// while it runs can create a new one, by the automatic consent of a
// first-party client or by a consent page the user approves at that moment;
// that grant and its tokens stay valid after the call returns. To shut a user
// out, make the store given to [WithUserStore] stop resolving the subject
// before the call: sign-ins, codes and refresh tokens are then refused. For a
// user who keeps the account, repeat the call: it lists the new grant too.
//
// The call is idempotent: a subject that holds no grants returns nil.
// A subject that is empty, has leading or trailing white space, or has a
// NUL byte or invalid UTF-8 is a configuration_error [*Error], as is a
// store without a grant substore. White space is refused because a lookup
// of "alice " can match the rows of "alice" on MySQL. A subject over 255
// characters is accepted although sign-in refuses it, so that what a store
// holds for one can still be revoked; the shipped stores hold nothing for it.
//
// Store failures are wrapped in a server_error [*Error]; every grant is
// attempted and their failures are joined, so one unreachable grant does
// not leave the others live, and the call can be retried. Each failure is
// also logged with its grant ID: a retry does not find a grant whose record
// was deleted before the store failed.
//
// The device_code and CIBA grants record a grant at redemption, and a
// token exchange issues under the grant of its subject_token, so their
// credentials are retired here too; a poll redeeming while the call runs
// is refused and its credentials retired. A device code or CIBA request
// approved but not yet redeemed records no grant and is not reached: its
// redemption is refused once the UserStore no longer knows the subject.
// Credentials issued without a grant
// record are NOT reached: those a [CustomGrantHandler] issues, whose
// subject the handler rather than a grant record vouches for, and the
// access tokens of the jwt-bearer grant ([WithJWTBearerGrant]), ID-JAG
// redemptions included. They stop only when they expire or are revoked
// individually; for jwt-bearer, the next redemption is refused once the
// subject resolver or the UserStore no longer knows the subject.
//
// Browser sessions, lockout counters and factor records are not
// touched. To erase a deleted user's data including its sessions, call
// [Provider.ForgetSubject], which runs RevokeSubject first.
//
// Under [WithSharedSignals] a CAEP session-revoked SET is queued for
// every receiver the subject holds a grant with, before the grants are
// torn down, since the grants are what name the receivers. A failure to
// queue it is audited as ssf.enqueue_failed and does not stop the
// revocation.
func (p *Provider) RevokeSubject(ctx context.Context, subject string) error {
	if err := checkSubjectLookup("RevokeSubject: subject", subject); err != nil {
		return err
	}
	ctx = p.cfg.detached.Track(ctx)
	grants := p.cfg.substores().Grants()
	if nilcheck.IsNil(grants) {
		return newConfigurationError("RevokeSubject: the store has no GrantStore", nil)
	}
	list, err := grants.ListBySubject(ctx, subject)
	if err != nil {
		return &Error{
			Code:        codeServerError,
			Description: "RevokeSubject: store rejected ListBySubject",
			Cause:       err,
		}
	}
	if p.cfg.ssfTransmitter != nil {
		// Audited by the transmitter; the revocation proceeds regardless.
		_, _ = p.cfg.ssfTransmitter.Publish(ctx, ssf.EventSessionRevoked, subject, ssf.Fields{})
	}
	revoker := revocation.Revoker{
		RefreshTokens:      p.cfg.substores().RefreshTokens(),
		OpaqueAccessTokens: p.cfg.substores().OpaqueAccessTokens(),
		AccessTokens:       p.cfg.substores().AccessTokens(),
		GrantRevocations:   p.cfg.substores().GrantRevocations(),
		Strategy:           p.cfg.atRevocation,
		Now:                p.cfg.clock.Now().UTC(),
		TombstoneRetention: revocation.TombstoneRetention(p.cfg.accessTokenTTL),
		Reason:             "subject_revoked",
	}
	var errs []error
	for _, g := range lookup.Filter(list, subject, func(g *store.Grant) string { return g.Subject }) {
		if g.ID == "" {
			continue
		}
		if _, err := revoker.RevokeGrant(ctx, grants, g.ID, p.cfg.clock); err != nil {
			// A retry finds only the grants whose record is still there.
			p.cfg.logger.ErrorContext(ctx, "op: RevokeSubject did not revoke a grant completely", "grant_id", g.ID, "error", err)
			errs = append(errs, fmt.Errorf("grant %s: %w", g.ID, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return &Error{
			Code:        codeServerError,
			Description: "RevokeSubject: store rejected the grant teardown",
			Cause:       err,
		}
	}
	return nil
}

// checkSubjectArgument refuses a caller-supplied subject that is empty or
// not [identifier.Acceptable]. what names the argument in the error.
func checkSubjectArgument(what, subject string) error {
	if !identifier.Storable(subject) {
		return newConfigurationError(what+" must be valid UTF-8 without a NUL byte and at most 255 characters", nil)
	}
	return checkSubjectLookup(what, subject)
}

// checkSubjectLookup is [checkSubjectArgument] without the length limit, for
// the calls that end or erase whatever a store holds.
func checkSubjectLookup(what, subject string) error {
	if subject == "" {
		return newConfigurationError(what+" must not be empty", nil)
	}
	if !identifier.Text(subject) {
		return newConfigurationError(what+" must be valid UTF-8 without a NUL byte", nil)
	}
	if identifier.HasOuterSpace(subject) {
		return newConfigurationError(what+" must not have leading or trailing white space", nil)
	}
	return nil
}
