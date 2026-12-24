package authorizeendpoint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/commitretry"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
)

// mintAndRedirect persists a fresh authorization code bound to the existing
// grant and redirects the browser to redirect_uri?code=...&state=.... It
// reports false, with nothing written, when the consent has ended meanwhile.
func mintAndRedirect(
	w http.ResponseWriter,
	r *http.Request,
	deps resolved,
	req *authorize.Request,
	client *store.Client,
	active *sessions.Active,
	hint authorizeHint,
) (answered bool) {
	if active == nil || (hint.grant == nil && hint.autoGrant == nil) {
		// Defensive: the dispatcher only reaches mintAndRedirect when
		// both are non-nil. Surface a server_error redirect so a
		// future regression is observable.
		emitServerError(w, r, deps.failing(auditevent.StageAuthorizationPrepare, req.ClientID), req, "missing session or grant for silent mint", errNoSilentGrant)
		return true
	}
	reported, err := reportSessionAuthContext(r.Context(), r, deps, req, active.Session.Subject,
		authn.State{}, sessionAuthContext(active))
	if err != nil {
		code, description, _ := terminalRefusal(err)
		if code == errServerError {
			emitServerError(w, r, deps.failing(auditevent.StageAuthContextRead, req.ClientID), req, description, err)
			return true
		}
		emitAuthorizeError(w, r, deps, req, code, description)
		return true
	}
	projected, err := projectRequestedSubject(r.Context(), deps, req, client, active.Session.Subject)
	if err != nil {
		emitServerError(w, r, deps.failing(auditevent.StageSubjectProject, req.ClientID), req, "could not resolve the requested subject", err)
		return true
	}
	codeID, err := keys.RandomBase64URL(codeByteLength)
	if err != nil {
		emitServerError(w, r, deps.failing(auditevent.StageRandomGenerate, req.ClientID), req, "could not allocate code", err)
		return true
	}
	durableGrant, err := commitSilentAuthorization(
		r.Context(),
		deps,
		req,
		client,
		active,
		hint,
		reported,
		projected,
		codeID,
	)
	if err != nil {
		return refuseSilentCommit(w, r, deps, req, err)
	}
	if hint.autoGrant != nil {
		deps.auditEmitter().Emit(r.Context(), audit.Event{
			Name:      opAuditConsentGrantedFirstParty,
			Level:     audit.LevelInfo,
			Message:   "first-party consent auto-granted",
			ActorID:   active.Session.Subject,
			ClientID:  client.ID,
			SessionID: active.Session.ID,
			IP:        auditRemoteIP(r, deps),
			UserAgent: truncateUserAgent(r.UserAgent()),
			Extras: map[string]any{
				"grant_id": durableGrant.ID,
				"scope":    slices.Clone(req.Scope),
			},
		})
	}
	emitCodeIssued(r.Context(), deps, active.Session.Subject, client.ID, active.Session.ID, codeID, durableGrant.ID, req.Scope)
	emitAuthorizeSuccess(w, r, deps, req, codeID)
	return true
}

// refuseSilentCommit answers a silent mint that committed nothing because of
// err. Like [mintAndRedirect] it reports false, with nothing written, when the
// consent has ended.
func refuseSilentCommit(w http.ResponseWriter, r *http.Request, deps resolved, req *authorize.Request, err error) (answered bool) {
	if errors.Is(err, errSilentConsentEnded) {
		return false
	}
	if code, description, ok := commitRefusal(err); ok {
		emitAuthorizeError(w, r, deps, req, code, description)
		return true
	}
	// A terminal-validation refusal keeps its own wire code: the
	// silent exit is subject to the same invariants as the
	// interactive one, so an RP sees the same answer whichever exit
	// the request happened to take. Anything else is a commit
	// failure.
	if code, description, _ := terminalRefusal(err); code != errServerError {
		emitAuthorizeError(w, r, deps, req, code, description)
		return true
	}
	deps.spent = req.PARRequestURI != "" && errors.Is(err, errCommitUnsettled) && !errors.Is(err, store.ErrConflict)
	emitServerError(w, r, deps.failing(auditevent.StageAuthorizationCommit, req.ClientID), req, "could not commit authorization code", err)
	return true
}

// commitSilentAuthorization persists the silent authorization — the grant
// the code hangs off and the code itself — inside one transaction.
//
// It shares [commitretry.Run] with the interaction-completion path
// because it shares the hazard: a returning user with two tabs open
// drives two silent mints for the same (subject, client), and a backend
// that versions the grant record fails whichever one reads first. The
// caller draws codeID once, before the first attempt, so a retry rewrites
// the same code rather than minting a second; everything the body writes
// is staged inside the transaction it opens, so an attempt that lost left
// neither a code nor a consumed request_uri behind.
func commitSilentAuthorization(
	ctx context.Context,
	deps resolved,
	req *authorize.Request,
	client *store.Client,
	active *sessions.Active,
	hint authorizeHint,
	reported grantAuthContext,
	projected projectedSubject,
	codeID string,
) (*store.Grant, error) {
	deps.ACRSatisfier = askedBeforeTransaction(ctx, deps, req, active)
	return commitretry.Run(ctx, func() (*store.Grant, error) {
		return attemptSilentAuthorization(ctx, deps, req, client, active, hint, reported, projected, codeID)
	})
}

// askedBeforeTransaction returns [Deps.ACRSatisfier] with its answers for the
// session of active given in advance. It is the embedder's, and may read the
// database: inside the transaction it would wait for a second connection.
func askedBeforeTransaction(ctx context.Context, deps resolved, req *authorize.Request, active *sessions.Active) ACRSatisfier {
	if deps.ACRSatisfier == nil {
		return nil
	}
	policy, answers := deps.ACRSatisfier, map[string]bool{}
	deps.ACRSatisfier = func(ctx context.Context, requested string, entry authn.EntryAuthn) bool {
		answer, known := answers[requested]
		if !known {
			answer = policy(ctx, requested, entry)
			answers[requested] = answer
		}
		return answer
	}
	_ = acrUnsatisfiedByRequest(ctx, deps, sessionAuthContext(active).entry(active.Session.Subject), req)
	return deps.ACRSatisfier
}

// errCommitUnsettled reports a commit that failed without telling whether it
// took effect, as when the answer of the database was lost.
var errCommitUnsettled = errors.New("authorizeendpoint: commit silent transaction")

// errSilentConsentEnded reports that the grant the decision matrix approved a
// silent mint from is gone, or no longer covers the request: the user or the
// embedder ended the consent in between, which is no fault of the store.
var errSilentConsentEnded = errors.New("authorizeendpoint: consent ended before the silent mint")

// probeError is the failed read after such a commit. It matches no sentinel
// the read wrapped: the commit alone decides on a retry and on the answer.
type probeError struct{ error }

func attemptSilentAuthorization(
	ctx context.Context,
	deps resolved,
	req *authorize.Request,
	client *store.Client,
	active *sessions.Active,
	hint authorizeHint,
	reported grantAuthContext,
	projected projectedSubject,
	codeID string,
) (*store.Grant, error) {
	if deps.Transactions == nil {
		return nil, errors.New("authorizeendpoint: transactional store unavailable")
	}
	tx, err := deps.Transactions.BeginTx(ctx)
	if err != nil {
		return nil, fmt.Errorf("authorizeendpoint: begin silent transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	txDeps := transactionalDeps(deps, tx)
	issuedAt := codeIssuedAt(deps)
	durableGrant, drops, err := resolveSilentGrant(ctx, txDeps, req, hint, reported)
	if err != nil {
		return nil, err
	}
	// The silent exit's terminal gate. The decision matrix approved this
	// mint against the session and the grant as they were when the
	// request arrived; the grant has since been re-read (and possibly
	// re-stamped) inside this transaction, so the invariants are settled
	// here against what the code is actually about to point at.
	//
	// The resolved authentication is discarded rather than stamped: it is
	// the session's record, and resolveSilentGrant has already written
	// what that record reports to this client onto the grant.
	exit, backing := silentExit(hint, active)
	if _, err := validateTerminalAuthorization(ctx, txDeps, req, terminalAuthorization{
		Exit:                   exit,
		Backing:                backing,
		Subject:                active.Session.Subject,
		Projected:              projected,
		Scope:                  req.Scope,
		ConsentFromCachedGrant: hint.autoGrant == nil,
		Grant:                  durableGrant,
	}); err != nil {
		return nil, err
	}
	binding := codeBinding{
		ID:       codeID,
		ClientID: client.ID,
		Subject:  durableGrant.Subject,
		GrantID:  durableGrant.ID,
		Scope:    slices.Clone(req.Scope),
		AuthTime: reported.AuthTime,
		ACR:      reported.ACR,
		AMR:      slices.Clone(reported.AMR),
	}
	// The code carries only the claims the grant covers.
	consented := *req
	consented.Claims = deps.claimsRule().Held(req.Claims, durableGrant)
	req = &consented
	code := newAuthorizationCode(req, binding, durableGrant, issuedAt, deps.AuthCodeTTL)
	if err := consumePARIfNeeded(ctx, txDeps, req); err != nil {
		return nil, err
	}
	if err := txDeps.Codes.Save(ctx, code); err != nil {
		return nil, fmt.Errorf("authorizeendpoint: save silent code: %w", err)
	}
	if err := tx.Commit(); err != nil {
		// A database may durably commit and then lose the ACK. Release the
		// transaction handle before probing the outer store.
		_ = tx.Rollback()
		committedCode, findErr := deps.Codes.Find(ctx, codeID)
		if findErr != nil && !errors.Is(findErr, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: %w (reading the code back: %w)", errCommitUnsettled, err, probeError{findErr})
		}
		if findErr != nil || !authorizationCodeMatches(committedCode, req, binding, true) {
			return nil, fmt.Errorf("%w: %w", errCommitUnsettled, err)
		}
	}
	emitGrantDrops(ctx, deps, durableGrant, drops)
	return durableGrant, nil
}

// resolveSilentGrant produces the durable grant a silent mint hangs its
// code off: the auto-grant the first-party skip planned, or the cached
// grant the decision matrix picked, re-read inside the transaction and
// re-stamped with what this request carries. reported is the
// authentication context [reportAuthContext] resolved for this request.
//
// It settles the record's identity and contents only. Whether that
// record describes an authorization the request may actually be served
// from is [validateTerminalAuthorization]'s call, which applies one set
// of rules to every exit that can emit a code.
func resolveSilentGrant(
	ctx context.Context,
	deps resolved,
	req *authorize.Request,
	hint authorizeHint,
	reported grantAuthContext,
) (*store.Grant, grantDrops, error) {
	if hint.autoGrant != nil {
		planned := *hint.autoGrant
		planned.AuthTime = reported.AuthTime
		planned.ACR = reported.ACR
		planned.AMR = slices.Clone(reported.AMR)
		return upsertGrant(ctx, deps, planned)
	}
	grant, err := deps.Grants.Find(ctx, hint.grant.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, grantDrops{}, errSilentConsentEnded
	}
	if err != nil {
		return nil, grantDrops{}, fmt.Errorf("authorizeendpoint: reload silent grant: %w", err)
	}
	if grant == nil || grant.ID != hint.grant.ID {
		return nil, grantDrops{}, errors.New("authorizeendpoint: authorization grant unavailable")
	}
	if !consentAlreadyCovered(deps, req, grant) {
		return nil, grantDrops{}, errSilentConsentEnded
	}
	// The grant may have been recorded by an older ceremony — or an
	// earlier request — than the one now being served. Re-stamp both
	// halves of what the grant carries forward so the code points at this
	// request's authorization rather than a previous one's:
	//
	//   - the session's authentication context as reported to this
	//     client, so the id_token reports the authentication the decision
	//     matrix just validated max_age / acr_values against instead of a
	//     stale (and possibly stronger) one;
	//   - the OIDC Core 1.0 §5.5 claims payload, so the token and
	//     userinfo endpoints project what this request asked for. Without
	//     it a returning subject who adds a claims parameter to an
	//     otherwise-covered request is served silently against the
	//     payload of the authorization that first created the grant.
	//
	// A request without the parameter leaves the grant's claims untouched,
	// matching reuseOrCreateGrant's rule that "absent" is not "erase". The
	// interactive and auto-grant paths do the equivalent through
	// upsertGrant.
	changed := stampGrantAuthContext(grant, reported)
	if req.Claims != nil {
		if claims := silentGrantClaims(deps, req, grant); !claimsPayloadEqual(grant.Claims, claims) {
			grant.Claims = claims
			changed = true
		}
	}
	var drops grantDrops
	if changed {
		drops.details = trimGrantDetails(grant, req.AuthorizationDetails)
		grant.UpdatedAt = deps.now().UTC()
		if err := deps.Grants.Save(ctx, grant); err != nil {
			return nil, grantDrops{}, fmt.Errorf("authorizeendpoint: refresh silent grant auth context: %w", err)
		}
	}
	return grant, drops, nil
}

// silentGrantClaims is the [store.Grant.Claims] g holds once req is served
// without asking: the claims of req its consent covers, and the same approvals.
func silentGrantClaims(deps resolved, req *authorize.Request, g *store.Grant) map[string]any {
	return authorize.EncodeGrantClaims(g.Claims, deps.claimsRule().Held(req.Claims, g), authorize.ApprovedClaims(g.Claims))
}
