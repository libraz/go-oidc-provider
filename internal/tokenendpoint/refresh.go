package tokenendpoint

import (
	"context"
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/commitretry"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// handleRefreshToken implements the "grant_type=refresh_token" branch of
// RFC 6749 §6 and the rotation contract of RFC 9700 §2.2.2. The function
// orchestrates client authentication, refresh-token exchange (which
// consumes the presented token), id_token re-issuance for OIDC grants,
// and rotation (which mints a new refresh token whose ParentID points
// at the just-consumed one).
//
// When the consumed refresh token was DPoP-bound the rotation path
// requires a matching proof on the request and re-binds the issued
// access / refresh tokens to the same thumbprint (RFC 9449 §5.2).
// When the consumed refresh token was mTLS-bound the path additionally
// requires a client cert whose RFC 8705 §3.1 thumbprint matches the
// stored value; mTLS bindings are NOT auto-upgraded mid-chain (unlike
// DPoP, which RFC 9449 §5.2 allows to bind opportunistically on
// first refresh).
func handleRefreshToken(w http.ResponseWriter, r *http.Request, deps Deps) {
	// Proof verification, client authentication, and the proof's replay
	// marking run in the order [authenticateWithDPoP] documents. The
	// bound-chain invariants (proof required when the presented refresh
	// token was DPoP-bound, jkt match) depend on the exchange outcome
	// and are enforced post-exchange via [enforceDPoPRefreshBinding].
	ctx := r.Context()
	dpopOut, client, ok := authenticateWithDPoP(ctx, w, r, deps, grantTypeRefreshToken)
	if !ok {
		return
	}
	in, ok := parseRefreshRequest(w, r)
	if !ok {
		return
	}
	if !checkTokenScopeAllowlist(w, deps, client.ID, in.RequestedScope) {
		return
	}
	authorizationDetails, ok := parseTokenAuthorizationDetails(w, r, deps, client)
	if !ok {
		return
	}
	// One section from the read that finds a replay to its revocation. A live
	// token leaves it after the read and stays bound to the caller. A caller that
	// leaves before its client is authenticated ends the request above.
	detached, release := timex.Linger(ctx, timex.SettleTimeout)
	defer release()
	presented, ok := findPresentedRefresh(ctx, detached, w, deps, in.Token)
	if !ok {
		return
	}
	if presented == nil || presented.Revoked {
		ctx = detached
	} else {
		release()
	}
	if presented != nil && !preflightRefreshBeforeConsume(ctx, w, r, deps, client, in, dpopOut, presented) {
		return
	}
	// Resolve authorization_details before opening the transaction. A SQL
	// transaction begins a read snapshot on its first lookup; doing this
	// preflight through the transaction immediately before Consume can leave
	// SQLite's WAL writer with a stale snapshot and produce SQLITE_BUSY_SNAPSHOT.
	// The effective details are immutable request state by the time Consume
	// starts, so both paths can reuse the same result.
	effectiveAuthorizationDetails, ok := preflightRefreshAuthorizationDetails(
		ctx,
		w,
		deps,
		presented,
		authorizationDetails,
	)
	if !ok {
		return
	}
	// The transaction exists to roll a failed issuance's Consume back; a
	// non-rotating exchange consumes nothing, so it has nothing to roll back.
	if deps.Transactions != nil && !deps.RefreshTokenRotationDisabled {
		handleRefreshTokenTransaction(
			ctx,
			w,
			r,
			deps,
			client,
			in,
			dpopOut,
			authorizationDetails,
			effectiveAuthorizationDetails,
			presented,
		)
		return
	}
	// No transaction to settle behind, but the response is still staged so a
	// replayed chain is retired before the client is told its token was
	// refused — the same ordering the transactional path gives.
	var cascade replayCascade
	var rotation rotationOutcome
	staged := httpx.NewBufferedWriter(http.StatusInternalServerError)
	completeRefreshToken(ctx, staged, r, deps, client, in, dpopOut, nil, effectiveAuthorizationDetails, nil, &cascade, &rotation)
	// Each write above landed as it ran, so a recorded rotation is durable.
	staged = rotation.confirm(ctx, deps, staged)
	rotation.emit(ctx, deps)
	cascade.run(ctx, deps)
	_ = staged.Commit(w)
}

// rotationOutcome carries the token.refreshed record of a rotation, and
// what the rotation persisted, out of the exchange, so both are acted on
// only once the rotation is durable: after Commit on the transactional
// path, where an attempt that loses a commit race or rolls back rotated
// nothing.
type rotationOutcome struct {
	event  *audit.Event
	issued *issuedUnderGrant
}

// record keeps ev for [rotationOutcome.emit].
func (o *rotationOutcome) record(ev audit.Event) {
	if o != nil {
		o.event = &ev
	}
}

// recordIssued keeps what the exchange persisted for [rotationOutcome.confirm].
func (o *rotationOutcome) recordIssued(issued issuedUnderGrant) {
	if o != nil {
		o.issued = &issued
	}
}

// confirm runs the post-persist grant-closure guard over what the exchange
// persisted, once that is durable, and returns the response to forward:
// staged while the grant is open, the refusal once a revocation has closed
// it. A refused rotation raises no token.refreshed record.
func (o *rotationOutcome) confirm(ctx context.Context, deps Deps, staged *httpx.BufferedWriter) *httpx.BufferedWriter {
	if o == nil || o.issued == nil {
		return staged
	}
	refusal := httpx.NewBufferedWriter(http.StatusInternalServerError)
	if refuseIssuanceUnderClosedGrant(ctx, refusal, deps, *o.issued, "refresh token rejected") {
		return staged
	}
	o.event = nil
	return refusal
}

// emit raises the recorded event, if a rotation recorded one.
func (o *rotationOutcome) emit(ctx context.Context, deps Deps) {
	if o != nil && o.event != nil {
		deps.audit().Emit(ctx, *o.event)
	}
}

// completeRefreshToken runs the post-Consume checks and issuance. reads is set
// inside a transaction. That path also revalidates authorization_details after
// its Consume, and gives up when reads are not for the chain it met.
func completeRefreshToken(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	deps Deps,
	client *store.Client,
	in refreshInputs,
	dpopOut *dpopOutcome,
	requestedAuthorizationDetails []map[string]any,
	authorizationDetails []map[string]any,
	reads *refreshReads,
	cascade *replayCascade,
	rotation *rotationOutcome,
) (rollback bool) {
	transactional := reads != nil
	if !transactional {
		deps.faults.spend()
	}
	exchanged, ok := exchangeRefresh(ctx, w, deps, client.ID, in, cascade)
	if !ok {
		return rollback
	}
	if transactional && !reads.covers(exchanged) {
		return true
	}
	if transactional && !revalidateRefreshAuthorizationDetails(
		ctx,
		w,
		deps,
		exchanged,
		requestedAuthorizationDetails,
		authorizationDetails,
	) {
		// The response is a protocol rejection, but the Consume that
		// preceded this barrier must not become durable. The transaction
		// caller uses this result to roll back rather than committing the
		// stale authorization-details decision.
		return true
	}
	if !requireRefreshableScope(w, deps, client, exchanged) {
		return rollback
	}
	if !enforceDPoPRefreshBinding(w, deps, dpopOut, exchanged.DPoPJKT) {
		return rollback
	}
	if !requireMTLSMatch(w, r, deps, client, exchanged.MTLSCertThumbprint) {
		return rollback
	}
	binding := tokenBinding{
		DPoPJKT:        dpopOut.JKT,
		MTLSThumbprint: exchanged.MTLSCertThumbprint,
	}
	if !enforceRefreshSenderConstraint(w, deps, binding) {
		return rollback
	}
	if !transactional {
		reads = readRefreshUser(ctx, deps, exchangedChain(exchanged))
	}
	if !requireLiveRefreshSubject(ctx, w, deps, client.ID, reads, cascade) {
		return rollback
	}
	// The preflight misses a grace retry's record, and one its read lagged on.
	if !requireIssuedSubject(ctx, w, deps, client, &store.RefreshToken{
		Subject: exchanged.Subject, SubjectPublic: exchanged.SubjectPublic,
		IssuedSubject: exchanged.IssuedSubject, GrantID: exchanged.GrantID,
	}) {
		// Nothing issues, so a transactional Consume is undone.
		return true
	}
	issueRefreshResponse(ctx, w, deps, client, exchanged, reads.user, binding, authorizationDetails, transactional, rotation)
	return false
}

// requireRefreshableScope reports whether the client may still refresh the
// scope of the chain. Returns false when a response has been written.
func requireRefreshableScope(w http.ResponseWriter, deps Deps, client *store.Client, exchanged *refresh.Exchanged) bool {
	return checkTokenScopeAllowlist(w, deps, client.ID, exchanged.Scope) &&
		requireRegisteredScopes(w, client, exchanged.Scope) &&
		enforceStrictOfflineAccess(w, deps, exchanged.BoundScope, exchanged.Origin)
}

// requireLiveRefreshSubject answers for the user in reads before anything is
// minted, grace retries included. A subject the user store no longer holds
// arms cascade to tear the grant down at the settle point and answers
// invalid_grant; a store fault answers server_error. Returns false when a
// response has already been written.
func requireLiveRefreshSubject(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	clientID string,
	reads *refreshReads,
	cascade *replayCascade,
) bool {
	if reads.userErr == nil {
		return true
	}
	if reads.userStage != auditevent.StageUserLookup {
		failToken(ctx, w, deps, reads.userStage, reads.userErr)
		return false
	}
	if errors.Is(reads.userErr, revocation.ErrSubjectDeprovisioned) {
		cascade.armDeprovisioned(deprovisionedRedemption{
			ClientID:  clientID,
			Subject:   reads.subject,
			GrantType: grantTypeRefreshToken,
			GrantID:   reads.chain.GrantID,
		})
	}
	writeSubjectLookupError(ctx, w, deps, reads.userErr)
	return false
}

// handleRefreshTokenTransaction stages every post-preflight refresh mutation
// behind a transaction and only forwards the buffered response after Commit.
// A signing/JWE/cache/write failure consequently rolls Consume back instead of
// stranding the predecessor refresh token.
//
// The RFC 9700 §2.2.2 replay cascade is the one mutation that is NOT staged:
// it runs against the non-transactional substore handles once the transaction
// has settled, in the commit and the rollback direction alike, and before the
// response reaches the client. See [replayCascade] for why it cannot live
// inside the transaction.
func handleRefreshTokenTransaction(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	deps Deps,
	client *store.Client,
	in refreshInputs,
	dpopOut *dpopOutcome,
	requestedAuthorizationDetails []map[string]any,
	authorizationDetails []map[string]any,
	presented *store.RefreshToken,
) {
	// A used or unknown token reads nobody: a replay needs no user, and a
	// grace retry learns of its chain inside the transaction.
	reads := &refreshReads{}
	if presented != nil && !presented.Revoked {
		reads = readBeforeRefreshTransaction(ctx, deps, client, recordedChain(presented), presented.Scope)
	}
	var cascade replayCascade
	run := func() (*httpx.BufferedWriter, error) {
		deps.faults.hold()
		return runRefreshTokenTransaction(
			ctx,
			r,
			deps,
			client,
			in,
			dpopOut,
			requestedAuthorizationDetails,
			authorizationDetails,
			reads,
			&cascade,
		)
	}
	reread := false
	staged, err := runRefreshAttempts(ctx, run, func() (bool, error) {
		if reads.missing == nil {
			return false, nil
		}
		if reread {
			return false, errChainMoved
		}
		reread = true
		reads = readBeforeRefreshTransaction(ctx, deps, client, *reads.missing, reads.missingScope)
		return true, nil
	})
	// The transaction has settled by the time the helper returns, so the direct
	// substore handles are free and a replayed chain is retired here — before
	// the client is told anything, and in both settle directions.
	cascade.run(ctx, deps)
	reportHeldFault(ctx, deps)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageRefreshTransaction, err)
		return
	}
	_ = staged.Commit(w)
}

// runRefreshAttempts runs a refresh transaction, and again for each of two
// reasons.
//
// One that lost to another transaction runs again through [commitretry.Run].
// A backend that checks consumed_at only at Commit lets two concurrent
// presentations of one token both pass Consume; the loser's re-run sees the
// winner's consumed_at and ends exactly as a serialising backend would:
// invalid_grant with the RFC 9700 §2.2.2 cascade armed, or the grace response.
//
// An attempt that met a chain nothing was read for rolled back too. reread
// then reads for that chain, outside any transaction, and reports true; it
// fails when the attempt after that meets yet another.
func runRefreshAttempts(
	ctx context.Context, run func() (*httpx.BufferedWriter, error), reread func() (bool, error),
) (*httpx.BufferedWriter, error) {
	return commitretry.Run(ctx, func() (*httpx.BufferedWriter, error) {
		for {
			staged, err := run()
			if err != nil {
				return nil, err
			}
			again, err := reread()
			if err != nil {
				return nil, err
			}
			if !again {
				return staged, nil
			}
		}
	})
}

// runRefreshTokenTransaction stages the refresh exchange behind a transaction
// and settles it, handing the staged response back for the caller to forward.
// A non-nil error means the transaction could not be opened or could not be
// settled, and the caller owes the client a server_error.
//
// The staged response is deliberately NOT written here: the caller runs the
// replay cascade between the settle and the write, so nothing observable
// depends on how the HTTP layer happens to buffer the response.
func runRefreshTokenTransaction(
	ctx context.Context,
	r *http.Request,
	deps Deps,
	client *store.Client,
	in refreshInputs,
	dpopOut *dpopOutcome,
	requestedAuthorizationDetails []map[string]any,
	authorizationDetails []map[string]any,
	reads *refreshReads,
	cascade *replayCascade,
) (*httpx.BufferedWriter, error) {
	held, release := audit.Hold(deps.audit())
	runAgain := false
	defer func() {
		// What an attempt that runs again reported did not happen.
		if !runAgain {
			release()
		}
	}()
	tx, err := deps.Transactions.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	staged := httpx.NewBufferedWriter(http.StatusInternalServerError)
	var rotation rotationOutcome
	rollback := completeRefreshToken(
		ctx,
		staged,
		r,
		reads.bindTo(deps, tx, held),
		client,
		in,
		dpopOut,
		requestedAuthorizationDetails,
		authorizationDetails,
		reads,
		cascade,
		&rotation,
	)
	// Preserve OAuth rejection semantics that intentionally finalize token
	// state (notably tombstoned-grant mint refusal, which rejects only after
	// Consume has spent the presented token) while rolling back server-side
	// failures in token assembly/persistence. Request-shape and narrowing
	// rejections are handled before Exchange.
	if rollback || staged.Status() >= http.StatusInternalServerError || staged.Status() == 0 {
		if err := lostToAnother(deps.faults, reads, cascade); err != nil {
			runAgain = true
			return nil, err
		}
		return staged, nil
	}
	deps.faults.spend()
	if err := tx.Commit(); err != nil {
		if cascade.armed() {
			// A replay stages nothing: Consume refused the presented token, so
			// the transaction carries no write whose loss the client needs to
			// hear about. Reporting the settle fault as server_error would
			// replace a correct RFC 6749 §5.2 invalid_grant with a 5xx and bury
			// the finding; the cascade retires the chain either way.
			release()
			reportTokenFault(ctx, deps, auditevent.StageRefreshTransaction, err)
			return staged, nil
		}
		if errors.Is(err, store.ErrConflict) {
			runAgain = true
			deps.faults.keep() // nothing was written
		}
		return nil, err
	}
	release()
	staged = rotation.confirm(ctx, deps, staged)
	rotation.emit(ctx, deps)
	return staged, nil
}

// lostToAnother returns the cause when the attempt failed only because another
// transaction got ahead, and takes the failure from faults. An armed cascade is
// an answer that stands, and a conflict read before the transaction would only
// be met again.
func lostToAnother(faults *faultSink, reads *refreshReads, cascade *replayCascade) error {
	if cascade.armed() || errors.Is(reads.userErr, store.ErrConflict) || errors.Is(reads.publicErr, store.ErrConflict) {
		return nil
	}
	return faults.takeConflict()
}

// refreshInputs is the de-structured view of the form parameters the
// handler consumes for the refresh_token grant.
type refreshInputs struct {
	Token          string
	RequestedScope []string
}

// parseRefreshRequest validates the required form fields. The "scope"
// parameter is optional; an empty value means "use the bound scope".
func parseRefreshRequest(w http.ResponseWriter, r *http.Request) (refreshInputs, bool) {
	in := refreshInputs{
		Token:          r.PostForm.Get("refresh_token"),
		RequestedScope: oidcscope.Parse(r.PostForm.Get("scope")),
	}
	if in.Token == "" {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidRequest, "refresh_token is required")
		return refreshInputs{}, false
	}
	return in, true
}

// newRefreshExchanger builds the [refresh.Exchanger] the refresh path
// drives. The exchanger always defers the RFC 9700 §2.2.2 chain cascade:
// the token endpoint owns when it runs (see [replayCascade]) so the same
// ordering holds whether or not the request took the transactional path.
func newRefreshExchanger(deps Deps) (*refresh.Exchanger, error) {
	return refresh.NewExchanger(refresh.ExchangerConfig{
		Store:              deps.RefreshTokens,
		Clock:              deps.Clock,
		GraceTTL:           deps.RefreshTokenGraceTTL,
		Audit:              deps.audit(),
		DeferReplayCascade: true,
		RotationDisabled:   deps.RefreshTokenRotationDisabled,
	})
}

// exchangeRefresh runs the [refresh.Exchanger] and translates sentinel
// errors into the wire form. A detected replay arms cascade so the caller
// retires the chain after the surrounding transaction settles. Returns
// ok=false when a response has already been written.
func exchangeRefresh(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	clientID string,
	in refreshInputs,
	cascade *replayCascade,
) (*refresh.Exchanged, bool) {
	exchanger, err := newRefreshExchanger(deps)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageConfiguration, err)
		return nil, false
	}
	exchanged, err := exchanger.Exchange(ctx, refresh.ExchangeInput{
		Token:          in.Token,
		ClientID:       clientID,
		RequestedScope: in.RequestedScope,
	})
	if err != nil {
		if errors.Is(err, refresh.ErrTokenReplayed) {
			cascade.arm(in.Token)
		}
		writeRefreshExchangeError(ctx, w, deps, err)
		return nil, false
	}
	return exchanged, true
}

// writeRefreshExchangeError maps the refresh-package sentinels onto wire
// codes. Replay *detection* lives inside [refresh.Exchanger]; the chain
// cascade it implies is armed by [exchangeRefresh] and run at the request's
// settle point, so this function only has to surface the right wire code.
func writeRefreshExchangeError(ctx context.Context, w http.ResponseWriter, deps Deps, err error) {
	switch {
	case errors.Is(err, refresh.ErrTokenMissing),
		errors.Is(err, refresh.ErrTokenExpired),
		errors.Is(err, refresh.ErrTokenReplayed),
		errors.Is(err, refresh.ErrClientMismatch):
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "refresh token rejected")
	case errors.Is(err, refresh.ErrScopeWidening):
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidScope,
			"requested scope exceeds the original grant")
	default:
		failToken(ctx, w, deps, auditevent.StageRefreshTokenRedeem, err)
	}
}
