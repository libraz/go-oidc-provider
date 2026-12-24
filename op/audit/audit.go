// Package audit is the closed catalogue of audit event names the OP emits
// through the logger given to op.WithAuditLogger (or op.WithLogger), and the
// catalogue rows that map each event onto its Prometheus counter.
//
// An event names a failure by code and stage. The text of the error behind it
// is in no event; it goes to the logger given to op.WithLogger.
//
// Stable since v1.5.
package audit

import "github.com/libraz/go-oidc-provider/internal/auditevent"

// Event identifies a structured audit event the OP emits. The
// constants below are the closed catalogue handler code selects from;
// new event names are added here once the handler that emits them
// lands.
//
// The naming convention is "<area>.<verb>" (or
// "<area>.<verb>.<qualifier>") so dashboards can pre-aggregate by
// area without parsing a free-form message.
//
// When op.WithPrometheus is configured, a curated subset of these
// events is mirrored onto Prometheus counters by the package-internal
// metrics bridge — a single emission updates both the slog audit
// stream and the matching counter.
//
// Stable since v1.5. New events MAY be added in a minor release.
// Existing event names are part of the API surface: renaming one is a
// breaking change, which CHANGELOG.md marks BREAKING.
type Event string

// EventDefinition describes one row in the OP's closed audit-event
// catalog. MetricName is empty for audit-only events. MetricLabel is the
// bounded label value used by category or fixed-kind counters; it is empty for
// scalar counters and counters whose labels come from structured event fields.
type EventDefinition struct {
	Event       Event
	MetricName  string
	MetricLabel string
}

// Catalog returns a copy of the complete audit-event catalog. The
// same internal registry drives the Prometheus bridge, so event discovery and
// metric routing cannot drift.
func Catalog() []EventDefinition {
	internalCatalog := auditevent.Catalog()
	out := make([]EventDefinition, 0, len(internalCatalog))
	for _, definition := range internalCatalog {
		out = append(out, EventDefinition{
			Event:       Event(definition.Name),
			MetricName:  auditevent.MetricName(definition.Metric),
			MetricLabel: definition.Label,
		})
	}
	return out
}

// Account-management events.
//
// Reserved vocabulary: the library emits none of the constants in this
// block. Account management — creating and deleting accounts,
// registering a passkey, enabling TOTP, changing a password, linking a
// federated identity — happens on the deployment's own admin surface,
// which the OP does not host. The names are catalogued so that surface
// and the OP's own records land in one vocabulary.
//
// A dashboard MUST NOT read silence here as evidence. No enrolment
// having been recorded means the deployment has not wired its
// account-management plane to this stream, not that no passkey was
// registered.
const (
	AccountCreated             = Event(auditevent.AuditAccountCreated)
	AccountDeleted             = Event(auditevent.AuditAccountDeleted)
	AccountEmailAdded          = Event(auditevent.AuditAccountEmailAdded)
	AccountEmailVerified       = Event(auditevent.AuditAccountEmailVerified)
	AccountEmailRemoved        = Event(auditevent.AuditAccountEmailRemoved)
	AccountEmailSetPrimary     = Event(auditevent.AuditAccountEmailSetPrimary)
	AccountPasskeyRegistered   = Event(auditevent.AuditAccountPasskeyRegistered)
	AccountPasskeyRemoved      = Event(auditevent.AuditAccountPasskeyRemoved)
	AccountTOTPEnabled         = Event(auditevent.AuditAccountTOTPEnabled)
	AccountTOTPDisabled        = Event(auditevent.AuditAccountTOTPDisabled)
	AccountPasswordChanged     = Event(auditevent.AuditAccountPasswordChanged)
	AccountRecoveryRegenerated = Event(auditevent.AuditAccountRecoveryRegenerated)
	RecoverySupportEscalation  = Event(auditevent.AuditRecoverySupportEscalation)
	AccountFederationLinked    = Event(auditevent.AuditAccountFederationLinked)
	AccountFederationUnlinked  = Event(auditevent.AuditAccountFederationUnlinked)
)

// Login / MFA events. One fires from the authenticator chain each
// time a factor resolves: the login.* pair for the factor that first
// identifies the user, the mfa.* pair for every factor after it. The
// event carries the subject as ActorID on the failure path as well as
// the success path — the op.LoginAttemptObserver feed withholds it
// there so a policy hook cannot be turned into an enumeration oracle,
// but this stream reaches the deployment's own audit sink and nothing
// on the wire, and a failed-login record without the account being
// guessed at answers no question worth asking.
const (
	LoginSuccess = Event(auditevent.AuditLoginSuccess)
	LoginFailed  = Event(auditevent.AuditLoginFailed)
	MFASuccess   = Event(auditevent.AuditMFASuccess)
	MFAFailed    = Event(auditevent.AuditMFAFailed)

	// Reserved vocabulary: the library never emits MFARequired,
	// StepUpRequired or StepUpSuccess. The OP defines the
	// names so a deployment's audit pipeline can carry them
	// consistently; silence on these three is not evidence that the
	// situation did not arise.
	//
	// Step-up is the embedder's decision. op.StepUpChallenge builds the
	// RFC 9470 WWW-Authenticate value, and the resource server that
	// sends it is the only party that knows which request needed a
	// stronger authentication and whether the one that came back
	// satisfied it; the OP sees an ordinary authorization request.
	//
	// MFARequired has no once-per-attempt point to fire from. The
	// chain does not decide "MFA is now required" separately from
	// prompting for the next factor, and a prompt is re-emitted on
	// every retry of that factor, so emitting here would count a user
	// mistyping one code as several demands for a second factor.
	// [MFASuccess] and [MFAFailed] carry the same
	// information without that ambiguity.
	MFARequired    = Event(auditevent.AuditMFARequired)
	StepUpRequired = Event(auditevent.AuditStepUpRequired)
	StepUpSuccess  = Event(auditevent.AuditStepUpSuccess)

	// LockoutStalled fires when the cross-factor brute-force
	// counter abandoned a failed attempt because its compare-and-swap
	// lost too many times in a row. The attempt was rejected, but it
	// was NOT counted: the subject's failure budget did not advance,
	// so a party that can sustain the contention can keep guessing
	// without ever reaching the lockout threshold. Sustained emissions
	// for one ActorID are the signal that matters — an isolated one is
	// ordinary contention under load.
	LockoutStalled = Event(auditevent.AuditLockoutStalled)

	// LockoutEngaged fires once when a failed attempt newly
	// engages the cross-factor brute-force lock: the subject was not
	// locked before the attempt and is locked after it. Attempts made
	// while the lock is already running do not repeat it. ActorID is
	// the subject. It is the operator's signal for "this user cannot
	// log in": the wire response for a locked password attempt stays
	// identical to a wrong password so it cannot enumerate accounts.
	//
	// Stable since v1.5.
	LockoutEngaged = Event(auditevent.AuditLockoutEngaged)

	// StepBeginFailed fires once when a LoginFlow step could not
	// begin, so a factor that refuses before prompting leaves a record.
	// Extras carry "step_kind" and "reason", one of "not_enrolled",
	// "aborted", "locked", "not_enrolled_skipped" (a one-of step passed
	// over because the subject has none of its factors),
	// "redirect_url_invalid" (a StepRedirect's authorization URL failed
	// the OP's checks) and "error".
	// ActorID is the subject when one is bound. A request the client
	// cancelled is not recorded.
	//
	// Stable since v1.5.
	StepBeginFailed = Event(auditevent.AuditLoginStepBeginFailed)
)

// Consent events. ConsentGranted fires when the user approves a
// consent prompt; ConsentGrantedFirstParty fires instead when
// first-party auto-consent applies, so a grant recorded without the
// user seeing a screen is distinguishable in the log from one they
// approved.
const (
	ConsentGranted           = Event(auditevent.AuditConsentGranted)
	ConsentGrantedFirstParty = Event(auditevent.AuditConsentGrantedFirstParty)

	// ConsentDetailsDropped fires, at warn, when a grant would hold more
	// than 256 KiB of authorization_details and its oldest elements, by
	// position, were dropped. A token issued for a dropped element loses
	// it at the next refresh. Extras: grant_id, and dropped, the number of
	// elements. The event is missing when the store committed the write
	// but its answer was lost.
	//
	// Stable since v1.6.
	ConsentDetailsDropped = Event(auditevent.AuditConsentDetailsDropped)

	// ConsentClaimsDropped fires, at warn, when a grant would hold more
	// than 16 KiB of claims approved by name and its oldest names, by
	// approval, were dropped. A dropped claim stops at once in new ID
	// Tokens and at UserInfo, also for tokens issued before. Extras:
	// grant_id, and dropped, the number of names. The event is missing
	// when the store committed the write but its answer was lost.
	//
	// Stable since v1.6.
	ConsentClaimsDropped = Event(auditevent.AuditConsentClaimsDropped)

	// Reserved vocabulary: the library never emits
	// ConsentGrantedDelta, ConsentSkippedExisting or
	// ConsentRevoked. They name real distinctions — a re-prompt
	// forced by a newly requested sensitive scope, a prompt skipped
	// because the stored grant already covered the request, and a
	// consent withdrawal — and a deployment is free to carry them from
	// its own account-management plane, but no code path in the library
	// raises one today. Do not build an alert that assumes their absence
	// means the situation did not occur.
	//
	// A withdrawal driven through the OAuth 2.0 Grant Management
	// endpoint does raise [GrantManagementRevoked], which is the
	// signal to use for the revocation case.
	ConsentGrantedDelta    = Event(auditevent.AuditConsentGrantedDelta)
	ConsentSkippedExisting = Event(auditevent.AuditConsentSkippedExisting)
	ConsentRevoked         = Event(auditevent.AuditConsentRevoked)
)

// Grant-management events. Fire from the OAuth 2.0 Grant Management
// endpoint after a client successfully revokes one of its own grants,
// or when the revoke side effect fails after the request has been
// authenticated. The failure event contains only fixed-stage evidence;
// it never carries a token or storage error body.
const (
	GrantManagementRevoked      = Event(auditevent.AuditGrantManagementRevoked)
	GrantManagementRevokeFailed = Event(auditevent.AuditGrantManagementRevokeFailed)
)

// Code / token events. Fire from the authorize-code issuance path
// and the token / revoke endpoints. TokenRevokeFailed is the
// /revoke companion to TokenRevoked: the wire response stays
// HTTP 200 per RFC 7009 §2.2, but a non-NotFound storage fault
// raises this event so SOC tooling can detect the silent-failure
// class (GHSA-7mqr-2v3q-v2wm). /token raises it when it cannot revoke the
// tokens of a replayed authorization code, with a "surface" that starts with
// code_replay_, and when it cannot retire a grant or approval whose user no
// longer exists, with one that starts with subject_deprovisioned. TokenRevoked
// is not raised then.
//
// TokenRevokeFailed, RefreshChainRevokeFailed and RefreshGrantRevokeFailed
// name the fault by "failure_stage" (access_token_check, ciba_request_redeem,
// code_lookup, device_code_redeem, grant_revoke, refresh_token_lookup or
// token_revoke) and "retryable", as described at [EndpointServerError], and
// are error-level. When no store failed they are warn-level and carry
// neither: "reason", or "err" with the value grant_unresolved, then says what
// was missing.
//
// RefreshChainRevokeFailed and RefreshGrantRevokeFailed fire
// when a refresh-token replay detection successfully observes the
// replay (the wire response is invalid_grant) but the cascade side-
// effects encounter a transport fault. They surface so SOC tooling can
// distinguish "chain successfully revoked" from "chain revoke silently
// failed" — the latter leaves the
// rotation chain intact even though the wire response indicated
// rejection, which is the audit gap these events close.
const (
	CodeIssued                          = Event(auditevent.AuditCodeIssued)
	CodeConsumed                        = Event(auditevent.AuditCodeConsumed)
	CodeReplayDetected                  = Event(auditevent.AuditCodeReplayDetected)
	TokenIssued                         = Event(auditevent.AuditTokenIssued)
	TokenRefreshed                      = Event(auditevent.AuditTokenRefreshed)
	TokenRevoked                        = Event(auditevent.AuditTokenRevoked)
	TokenRevokeFailed                   = Event(auditevent.AuditTokenRevokeFailed)
	RefreshReplayDetected               = Event(auditevent.AuditRefreshReplayDetected)
	RefreshChainRevokeFailed            = Event(auditevent.AuditRefreshChainRevokeFailed)
	RefreshGrantRevokeFailed            = Event(auditevent.AuditRefreshGrantRevokeFailed)
	RefreshPriorAccessTokenRevokeFailed = Event(auditevent.AuditRefreshPriorAccessTokenRevokeFailed)
	// RefreshSubjectChanged reports a refresh refused because the client's
	// current metadata yields another "sub" than the chain was issued with.
	// The chain stays valid: restoring the metadata restores the refresh.
	//
	// Stable since v1.6.
	RefreshSubjectChanged = Event(auditevent.AuditRefreshSubjectChanged)
	// TokenPairwiseSectorUnproven names a stored pairwise client that
	// registration would refuse today: it has no sector_identifier_uri and a
	// redirect URI that is not https, so it shares its users' "sub" values
	// with the https site at the same host. The "sub" is still issued. It
	// fires once per client and process, when the OP first derives a "sub"
	// for the client; Extras["sector"] is the host.
	//
	// Stable since v1.6.
	TokenPairwiseSectorUnproven = Event(auditevent.AuditTokenPairwiseSectorUnproven)
)

// Session / logout events. Fire from the session manager and the
// /end_session handler.
//
// The failure events carry "failure_stage" and "retryable" and no error
// text. SessionDestroyFailed names session_lookup or session_destroy,
// LogoutClientLookupFailed client_lookup, LogoutTokenRevokeFailed
// token_revoke, LogoutBackChannelResolveFailed
// grant_lookup or target_resolution. LogoutBackChannelFailed names one of:
//
//   - client_lookup, subject_projection: the relying party could not be
//     resolved.
//   - fanout_capacity: too many fan-outs were running, none was sent.
//   - logout_token_sign: the Logout Token could not be signed.
//   - delivery_blocked: the network policy refused the address.
//   - delivery_status: the relying party answered with an error status.
//   - delivery_timeout: it did not answer in time.
//   - delivery: any other transport failure.
const (
	SessionCreated                 = Event(auditevent.AuditSessionCreated)
	SessionDestroyed               = Event(auditevent.AuditSessionDestroyed)
	SessionAlreadyAbsent           = Event(auditevent.AuditSessionAlreadyAbsent)
	SessionDestroyFailed           = Event(auditevent.AuditSessionDestroyFailed)
	LogoutTokenRevokeFailed        = Event(auditevent.AuditLogoutTokenRevokeFailed)
	LogoutBackChannelDelivered     = Event(auditevent.AuditLogoutBackChannelDelivered)
	LogoutBackChannelFailed        = Event(auditevent.AuditLogoutBackChannelFailed)
	LogoutBackChannelResolveFailed = Event(auditevent.AuditLogoutBackChannelResolveFailed)
	LogoutBackChannelOverflow      = Event(auditevent.AuditLogoutBackChannelOverflow)
	LogoutClientLookupFailed       = Event(auditevent.AuditLogoutClientLookupFailed)

	// Reserved vocabulary: the library never emits
	// LogoutRPInitiated. /end_session records what it did to the
	// session — [SessionDestroyed], [SessionAlreadyAbsent] or
	// [SessionDestroyFailed] — rather than the fact that an RP
	// asked; those three are the signals to correlate on.
	LogoutRPInitiated = Event(auditevent.AuditLogoutRPInitiated)

	// BCLNoSessionsForSubject fires when a logout names a
	// session_id-bearing subject but the
	// back-channel coordinator finds zero RPs to notify. Under a
	// volatile SessionStore (Redis without persistence, Memcached,
	// or any in-memory tier under maxmemory eviction) this is the
	// signal that a session was evicted between establishment and
	// logout, narrowing OIDC Back-Channel Logout 1.0 §2.7's
	// best-effort delivery floor to zero. INFO-level: under volatile
	// placement the gap is expected; SOC tooling alerts on elevated
	// rates rather than per-event.
	BCLNoSessionsForSubject = Event(auditevent.AuditBCLNoSessionsForSubject)
)

// Defensive events. Fire from request-validation paths that detect
// abuse signals or operator-visible policy hits.
const (
	// Reserved vocabulary: the library never emits
	// RateLimitExceeded or RateLimitBypassed. They exist for
	// embedder-emitted events from operator-side rate-limit middleware
	// (reverse proxy, gateway, Go handler chains). The library does
	// NOT implement a generic per-IP / per-endpoint HTTP rate limit —
	// that responsibility lives with
	// the embedder per the project charter. The OP only owns the
	// authentication-flow brute-force gate wired through
	// op.WithAuthnLockoutStore, whose counted guesses — the one that
	// engages the lock included — are reported under the login.* /
	// mfa.* failure events, and the device-code user-code gate, which
	// emits [DeviceCodeUserCodeBruteForce]. These two constants exist so
	// audit pipelines can ingest embedder-side throttle decisions
	// under a vocabulary consistent with the rest of the OIDC
	// audit catalog.
	RateLimitExceeded = Event(auditevent.AuditRateLimitExceeded)
	RateLimitBypassed = Event(auditevent.AuditRateLimitBypassed)

	// PKCEViolation fires at the token endpoint when a code_verifier
	// fails: Extras carry endpoint "token" and reason "verifier_mismatch",
	// "verifier_format" or "challenge_method_unsupported", never the
	// verifier itself.
	PKCEViolation = Event(auditevent.AuditPKCEViolation)

	// RedirectURIMismatch fires when the OP refuses a redirect URI: a
	// redirect_uri at /authorize or /par, a post_logout_redirect_uri at
	// /end_session, and at the token endpoint a redirect_uri that differs
	// from the authorization request. Extras carry endpoint ("authorize",
	// "par", "end_session" or "token") and the presented redirect_uri.
	//
	// Except at the token endpoint, Extras also carry registered. It is
	// false for a URI the client never registered. It is true for one the
	// stored client lists but the OP does not redirect to: its host is one a
	// browser reads as another, or the profile requires https. That goes on
	// until the client record is repaired.
	RedirectURIMismatch = Event(auditevent.AuditRedirectURIMismatch)

	// Reserved vocabulary: the library never emits AlgLegacyUsed. A
	// request selecting a legacy algorithm is rejected on the wire and not
	// raised on the audit stream, so an absent event means "not
	// instrumented", not "did not happen".
	AlgLegacyUsed = Event(auditevent.AuditAlgLegacyUsed)

	// CORSPreflightAllowed fires every time the strict CORS layer
	// admits a cross-origin OPTIONS preflight (Origin in allowlist,
	// Access-Control-Request-Method present). The event surfaces the
	// short-circuit so SOC tooling can correlate dashboards that
	// otherwise observe only the actual (non-preflight) request — the
	// CORS wrapper answers the preflight with 204 directly and bypasses
	// every inner handler / outer middleware that the embedder
	// configured *below* the wrapper. The CORS handler MUST sit
	// outermost so embedder middleware (rate-limit, audit, metrics)
	// observes the request before this short-circuit; the audit event
	// makes the short-circuit visible regardless of wrapper order.
	CORSPreflightAllowed = Event(auditevent.AuditCORSPreflightAllowed)

	// CORSOriginRejected fires when the strict CORS layer refuses a
	// preflight because its Origin is not in the allowlist. Extras carry
	// origin, the presented value sanitised and bounded in length; nothing
	// else of the unauthenticated request is recorded.
	//
	// Stable since v1.6.
	CORSOriginRejected = Event(auditevent.AuditCORSOriginRejected)

	// DPoPLooseMethodCaseAdmitted fires when the DPoP verifier's
	// loose-method-case bridge admits a proof whose "htm" claim
	// differed from the request method only in ASCII case. The wire
	// response is unchanged — the proof was admitted — but SOC tooling
	// needs the signal so the bridge stays visible while the
	// responsible RP library is fixed.
	//
	// No option on this package enables the bridge, so a op.Provider
	// built through op.New verifies proofs in the RFC 9449 §4.3 strict
	// posture and never emits this event; the Prometheus counter it
	// mirrors onto therefore stays at zero. The constant and its
	// counter are part of the catalog so the emission path is already
	// wired if the opt-in is exposed. Warn-level when it does fire.
	DPoPLooseMethodCaseAdmitted = Event(auditevent.AuditDPoPLooseMethodCaseAdmitted)

	// KeyRetiredKidPresented fires when a JWS / JWE presented
	// for verification carries a "kid" header that matches an entry
	// in the OP signing keyset whose op.SigningKey.NotAfter retirement
	// deadline has elapsed. The wire response is the existing
	// signature-invalid taxonomy — the verifier treats the kid as if
	// it were unknown — but SOC tooling needs the signal because a
	// retired kid surfacing at verification time is the canonical
	// "rotation-after-leak token forge" attempt: an attacker who
	// captured the old private key before the rotation tries to ride
	// past the JWKS grace window by minting a fresh JWS that names
	// the retiring kid. The event is warn-level and carries the
	// rejected kid in the record's extras so dashboards can correlate
	// against the rotation timeline without parsing the slog message.
	KeyRetiredKidPresented = Event(auditevent.AuditKeyRetiredKidPresented)
)

// Internal failure events.
const (
	// EndpointServerError reports a request the OP could not serve for a
	// reason of its own: a store that did not answer, a signer that
	// refused, a random source that failed. The client gets server_error
	// (or the endpoint's plain 500 or error page).
	//
	// A fault that changed the outcome the caller asked for raises it once
	// per request, at error level, also when an event of its own names the
	// fault in more detail (client_authn.failure, custom_grant.failed,
	// session.destroy_failed). A 500 or 503 answer, or a server_error
	// redirect, is the usual sign but not the only one: a refresh
	// transaction that does not commit for a replayed token is refused as
	// invalid_grant and reported all the same.
	// So is an introspection answered inactive, or a revocation answered
	// 200, for a token the store could not look up or revoke.
	// Best-effort work beside the outcome, such as a notification or a
	// revocation cascade, only raises its own event.
	// There is no Prometheus projection. ClientID is set when the client is
	// known.
	//
	// A request its client gave up on raises nothing, whatever the store
	// was doing, and neither does the endpoint's own event for a failed
	// read. An event that says a session or credential outlived the
	// request is raised all the same. A store that hangs longer than clients wait is therefore
	// visible only when the request or the store's driver has a deadline of
	// its own.
	//
	// The event names the place and not the cause: the error text of a
	// store or signer may hold identifiers or credentials, so it is never
	// recorded here. It goes to the logger of op.WithLogger, on one line
	// with this event's name, endpoint and failure_stage. When another event
	// of the request carried the cause first (session.destroy_failed,
	// introspection.error, custom_grant.failed), or a login step logged it,
	// that line is the only one.
	//
	// Extras:
	//
	//   - "endpoint": authorize, backchannel_authentication,
	//     device_authorization, end_session, grant_management, interaction,
	//     interaction_callback, introspection, jwks, par, registration,
	//     revocation, shared_signals, token, userinfo.
	//   - "failure_stage": access_token_check, access_token_issue,
	//     assertion_check, auth_context_read, auth_time_read,
	//     authentication_step, authorization_commit, authorization_prepare,
	//     authorization_response, ciba_request_lookup, ciba_request_redeem,
	//     ciba_request_save, claims_build, client_authentication,
	//     client_certificate_read, client_delete, client_keys_fetch,
	//     client_lookup, client_save, code_redeem, configuration,
	//     cookie_build, custom_grant, device_code_lookup, device_code_redeem,
	//     device_code_save, dpop_proof_check, grant_closure_check,
	//     grant_lookup, grant_revoke, id_token_encrypt,
	//     id_token_issue, initial_token_lookup, initial_token_redeem,
	//     interaction_decode, interaction_lookup, interaction_save,
	//     issuer_keys_fetch, page_render, poll_evaluate,
	//     prior_access_token_revoke, pushed_request_decode,
	//     pushed_request_encode, pushed_request_lookup, pushed_request_save,
	//     random_generate, refresh_response_lookup, refresh_token_issue,
	//     refresh_token_lookup, refresh_token_redeem, refresh_transaction,
	//     registration_token_lookup, registration_token_save,
	//     request_object_check, request_object_fetch, response_encode,
	//     response_encrypt, response_sign, sector_identifier_fetch,
	//     session_destroy, session_lookup, session_save, ssf_event_lookup,
	//     ssf_event_save, ssf_stream_delete, ssf_stream_lookup,
	//     ssf_stream_save, subject_project, subject_resolve, token_issue,
	//     token_revoke, user_lookup. code_lookup is on [TokenRevokeFailed]
	//     only.
	//   - "retryable": false when a one-time credential of the request (an
	//     authorization code, a refresh token, a device code, an
	//     auth_req_id, a request_uri, an initial or registration access
	//     token, a submitted login form or the answer of an external login)
	//     may already be used up, true otherwise.
	//
	// Both name sets are closed within a release; a minor release may add
	// names.
	//
	// Stable since v1.6.
	EndpointServerError = Event(auditevent.AuditEndpointServerError)
)

// Interaction ceremony events. Fire from /interaction/{uid}, where the
// configured [interaction.Driver] owns the rendered surface, and from the
// StepRedirect callback.
const (
	// InteractionRenderFailed fires when the Driver returns an
	// error from Render without having written anything to the response.
	// The OP answers the request with a server_error page of its own.
	//
	// The event is error-level and names the prompt type that could not be
	// rendered, which is what makes a broken template attributable. It is
	// a deployment fault rather than an attack signal — a prompt no user
	// can be shown blocks every login that reaches it — so a non-zero
	// rate here warrants a page even though the request count looks
	// normal.
	//
	// A Driver that fails after committing its own status line does not
	// raise this event: the response already belongs to the Driver, and
	// the OP has nothing to add to what it already sent.
	//
	// Extras carry "prompt_type", "failure_stage" (page_render) and
	// "retryable". The Driver's own error goes to the operational logger.
	InteractionRenderFailed = Event(auditevent.AuditInteractionRenderFailed)

	// InteractionCallbackRejected fires when the callback of a
	// StepRedirect refuses a request before it reaches the Redirector.
	// The browser always sees the same 400; the cause is in Extras
	// "reason", one of "malformed" (a query the callback cannot accept;
	// a method other than GET is answered 405 and not recorded),
	// "missing_binding" (no interaction cookie that opens), "no_pending"
	// (no live interaction, no callback awaited, or another request
	// claimed it first), "kind_mismatch" (the path names another step),
	// "state_mismatch" and "expired". Extras "kind"
	// carries the path kind only when it is a configured StepRedirect
	// kind. Query values are never recorded.
	//
	// The event is warn-level and fires for unauthenticated requests:
	// state_mismatch or missing_binding with a configured kind is the
	// shape of a login-CSRF or mix-up attempt, while no_pending is also
	// what a user who reopens an old tab produces.
	//
	// Stable since v1.6.
	InteractionCallbackRejected = Event(auditevent.AuditInteractionCallbackRejected)
)

// Introspection events. Fire from the /introspect endpoint.
// IntrospectionError has two causes. A client that presents invalid
// credentials raises it at warn, so the embedder can spot probing for a
// known client_id even though RFC 7662 §2.3 mandates the wire response
// stays at the generic "invalid_client" code. A token lookup that a store
// could not answer raises it at error with "reason" store_unavailable,
// "failure_stage" (access_token_check, grant_lookup or
// refresh_token_lookup) and "retryable": the response says inactive, but the
// token was not judged.
const (
	IntrospectionError = Event(auditevent.AuditIntrospectionError)
)

// Client authentication events. Fire from /token, /par,
// /device_authorization, /bc-authorize and the grant management endpoint;
// /revoke raises none, and /introspect has [IntrospectionError]. The wire
// response is collapsed onto the canonical RFC 6749 §5.2 "invalid_client"
// shape — it deliberately hides whether the client_id was unknown, the
// secret was wrong, or the signed assertion failed verification — so SOC
// tooling needs an audit signal that carries the attempted client_id (when
// known), the auth method, and a short reason code for triage. This event
// fills that gap; the wire shape is unchanged.
const (
	ClientAuthnFailure = Event(auditevent.AuditClientAuthnFailure)

	// ClientAuthnPreviousSecret fires when a client authenticates
	// with client_secret_basic or client_secret_post using its previous
	// secret inside the rotation window. ClientID is the client and
	// Extras["method"] the method used; the secret is never attached.
	// Operators use it to find clients that still have to switch before
	// the window closes.
	//
	// Stable since v1.5.
	ClientAuthnPreviousSecret = Event(auditevent.AuditClientAuthnPreviousSecret)
)

// Dynamic Client Registration events. Fire from /register and
// /register/{client_id}.
//
// DCRIATInvalid, DCRIATExpired and DCRIATConsumed report a refused initial
// access token: an unknown one, one past its lifetime, and one with no uses
// left. The last is info instead of warn when a concurrent registration took
// the final use. DCRRATInvalid reports a refused registration access token.
// Its "reason" is client_not_found, non_dynamic_client, rat_missing or
// hash_mismatch; the response is the same for all four.
const (
	DCRIATConsumed           = Event(auditevent.AuditDCRIATConsumed)
	DCRIATExpired            = Event(auditevent.AuditDCRIATExpired)
	DCRIATInvalid            = Event(auditevent.AuditDCRIATInvalid)
	DCROpenRegistrationUsed  = Event(auditevent.AuditDCROpenRegistrationUsed)
	DCRClientRegistered      = Event(auditevent.AuditDCRClientRegistered)
	DCRClientMetadataRead    = Event(auditevent.AuditDCRClientMetadataRead)
	DCRClientMetadataUpdated = Event(auditevent.AuditDCRClientMetadataUpdated)
	DCRClientDeleted         = Event(auditevent.AuditDCRClientDeleted)
	DCRRATInvalid            = Event(auditevent.AuditDCRRATInvalid)
	DCRMetadataValidation    = Event(auditevent.AuditDCRMetadataValidation)

	// Cascade failures are operational signals emitted after a client record
	// has been deleted but one credential substore could not revoke its rows.
	// Extras carry "failure_stage" (token_revoke or grant_revoke) and
	// "retryable"; the store's own error goes to the operational logger.
	DCRCascadeRefreshRevokeFailed           = Event(auditevent.AuditDCRCascadeRefreshRevokeFailed)
	DCRCascadeGrantRevokeFailed             = Event(auditevent.AuditDCRCascadeGrantRevokeFailed)
	DCRCascadeAccessTokenRevokeFailed       = Event(auditevent.AuditDCRCascadeAccessTokenRevokeFailed)
	DCRCascadeOpaqueAccessTokenRevokeFailed = Event(auditevent.AuditDCRCascadeOpaqueAccessTokenRevokeFailed)

	// DCRCascadeSSFStreamDeleteFailed fires when deleting a client could not
	// delete its Shared Signals stream and the events queued for it. Unlike
	// the other cascade failures it can also fire before the client record is
	// deleted; the DELETE request then answers 500, the registration stays,
	// and the relying party can retry. Extras carry "failure_stage"
	// (ssf_stream_delete) and "retryable".
	//
	// Stable since v1.6.
	DCRCascadeSSFStreamDeleteFailed = Event(auditevent.AuditDCRCascadeSSFStreamDeleteFailed)

	// DCRCascadeSubjectSnapshotFailed fires when a client was deleted but
	// the subjects holding its grants could not be listed before, so its
	// Back-Channel Logout was not sent or the hook that receives the
	// subjects was not called. A client with neither raises nothing. The
	// credentials are revoked all the same. Extras carry "failure_stage"
	// (grant_lookup) and "retryable".
	//
	// Stable since v1.6.
	DCRCascadeSubjectSnapshotFailed = Event(auditevent.AuditDCRCascadeSubjectSnapshotFailed)
)

// Device-flow events. Fire from the /device_authorization endpoint,
// the verification ceremony, and the token-endpoint device_code grant.
//
// The verification-ceremony and revocation events are raised by the
// helpers in
// [github.com/libraz/go-oidc-provider/op/devicecodekit], which run in
// the embedder's HTTP layer rather than in a handler the OP mounts.
// They therefore ride the logger set on that package's dependency
// bundle, not the one given to op.WithAuditLogger; a deployment that
// wants them in its audit stream points both at the same sink.
const (
	DeviceAuthorizationIssued          = Event(auditevent.AuditDeviceAuthorizationIssued)
	DeviceAuthorizationRejected        = Event(auditevent.AuditDeviceAuthorizationRejected)
	DeviceAuthorizationUnboundRejected = Event(auditevent.AuditDeviceAuthorizationUnboundRejected)
	DeviceCodeVerificationApproved     = Event(auditevent.AuditDeviceCodeVerificationApproved)
	DeviceCodeVerificationDenied       = Event(auditevent.AuditDeviceCodeVerificationDenied)
	DeviceCodeUserCodeBruteForce       = Event(auditevent.AuditDeviceCodeUserCodeBruteForce)
	DeviceCodeTokenIssued              = Event(auditevent.AuditDeviceCodeTokenIssued)
	DeviceCodeTokenRejected            = Event(auditevent.AuditDeviceCodeTokenRejected)
	DeviceCodeTokenSlowDown            = Event(auditevent.AuditDeviceCodeTokenSlowDown)

	// DeviceCodeRevoked fires from the public revoke helper
	// ([github.com/libraz/go-oidc-provider/op/devicecodekit.Revoke]).
	// The helper atomically disables Pending / Approved records and
	// cascade-revokes every configured credential store whose GrantID
	// matches the device_code: JWT access tokens (per-JTI registry or
	// grant tombstone), opaque access tokens, and refresh tokens.
	// Consumed records retain their issuance-history state while the
	// credential cascade runs; repeating the helper retries any partial
	// cascade. When the record is gone the event has no client_id and its
	// previous_status is "absent".
	//
	// Extras carry client_id, reason, previous_status,
	// device_code_hash, and cascade_complete. Substore-specific extras
	// are present when that surface was attempted:
	// revoked_access_tokens, grant_tombstone_written,
	// revoked_opaque_access_tokens, and
	// refresh_token_cascade_complete.
	DeviceCodeRevoked = Event(auditevent.AuditDeviceCodeRevoked)

	// DeviceCodePollObservationFailed fires when the
	// token-endpoint device_code grant observed a substore fault
	// while persisting the LastPolledAt stamp on a poll. The wire
	// response is unchanged — the poll decision still proceeds,
	// fail-open, because the stamp is best-effort observability
	// rather than a single-use gate — but SOC tooling needs the
	// signal so a transient store outage that quietly defeats the
	// slow_down ladder is visible. Error-level: a healthy deployment
	// should never emit this event. Extras carry "failure_stage"
	// (device_code_save) and "retryable". Mirrors
	// [CIBAPollObservationFailed] for the device-flow surface.
	DeviceCodePollObservationFailed = Event(auditevent.AuditDeviceCodePollObservationFailed)

	// DeviceCodePollAbuseLockout fires when a device polls faster than
	// slow_down allows often enough that the token endpoint denies the
	// record. Extras carry strikes and max_strikes. Mirrors
	// [CIBAPollAbuseLockout].
	//
	// Stable since v1.6.
	DeviceCodePollAbuseLockout = Event(auditevent.AuditDeviceCodePollAbuseLockout)
)

// CIBA events. Fire from the /bc-authorize endpoint, the embedder's
// authentication-device interaction, and the token-endpoint CIBA grant.
const (
	CIBAAuthorizationIssued          = Event(auditevent.AuditCIBAAuthorizationIssued)
	CIBAAuthorizationRejected        = Event(auditevent.AuditCIBAAuthorizationRejected)
	CIBAAuthorizationUnboundRejected = Event(auditevent.AuditCIBAAuthorizationUnboundRejected)

	// Reserved vocabulary: the library never emits
	// CIBAAuthDeviceApproved or CIBAAuthDeviceDenied. The
	// approval and denial transitions are made by the embedder calling
	// store.CIBARequestStore.Approve / Deny directly, and no library code
	// path sits between that call and the store, so there is nowhere for
	// the OP to observe the decision. The names are reserved so a
	// deployment raising them from its own authentication device lands in
	// the same vocabulary as the events the OP does raise for the request.
	CIBAAuthDeviceApproved = Event(auditevent.AuditCIBAAuthDeviceApproved)
	CIBAAuthDeviceDenied   = Event(auditevent.AuditCIBAAuthDeviceDenied)

	// Token-endpoint CIBA grant outcomes.
	CIBAPollAbuseLockout = Event(auditevent.AuditCIBAPollAbuseLockout)
	CIBATokenIssued      = Event(auditevent.AuditCIBATokenIssued)
	CIBATokenRejected    = Event(auditevent.AuditCIBATokenRejected)
	CIBATokenSlowDown    = Event(auditevent.AuditCIBATokenSlowDown)

	// CIBAPollObservationFailed fires when the token-endpoint
	// CIBA grant observed a substore fault while persisting the
	// LastPolledAt stamp on a poll. The wire response is unchanged —
	// the poll decision still proceeds, fail-open, because the
	// stamp is best-effort observability rather than a single-use
	// gate — but SOC tooling needs the signal so a transient store
	// outage that quietly defeats the slow_down ladder is visible.
	// Error-level: a healthy deployment should never emit this event.
	// Extras carry "failure_stage" (ciba_request_save) and "retryable".
	CIBAPollObservationFailed = Event(auditevent.AuditCIBAPollObservationFailed)
)

// Custom-grant dispatch events. Requested and Failed describe dispatcher
// outcomes; RefreshDropped records a successful response whose refresh token
// was withheld by one of the issuance gates documented on
// op.CustomGrantResponse.IssueRefreshToken. The event's extras name the gate
// that fired under the "reason" key.
const (
	CustomGrantRequested      = Event(auditevent.AuditCustomGrantRequested)
	CustomGrantFailed         = Event(auditevent.AuditCustomGrantFailed)
	CustomGrantRefreshDropped = Event(auditevent.AuditCustomGrantRefreshDropped)
)

// Token-exchange events. Fire from the in-tree RFC 8693 handler.
// Every successful exchange emits Requested + Granted; rejections
// emit Requested + one of the failure-class events depending on the
// gate that fired.
//
// The handler cannot import op — the import graph runs one way — so it
// names its own constants. Those constants are not a second copy of
// these: both sides resolve the same internal/auditevent registry, so
// an event renamed there moves the public constant and the handler's
// together.
const (
	TokenExchangeRequested             = Event(auditevent.AuditTokenExchangeRequested)
	TokenExchangeGranted               = Event(auditevent.AuditTokenExchangeGranted)
	TokenExchangePolicyDenied          = Event(auditevent.AuditTokenExchangePolicyDenied)
	TokenExchangePolicyError           = Event(auditevent.AuditTokenExchangePolicyError)
	TokenExchangeScopeInflationBlocked = Event(auditevent.AuditTokenExchangeScopeInflationBlocked)
	TokenExchangeAudienceBlocked       = Event(auditevent.AuditTokenExchangeAudienceBlocked)
	TokenExchangeTTLCapped             = Event(auditevent.AuditTokenExchangeTTLCapped)
	TokenExchangeActChainTooDeep       = Event(auditevent.AuditTokenExchangeActChainTooDeep)
	TokenExchangeEmptyScopeRejected    = Event(auditevent.AuditTokenExchangeEmptyScopeRejected)
	TokenExchangeActorEqualsSubject    = Event(auditevent.AuditTokenExchangeActorEqualsSubject)
	TokenExchangeSubjectTokenExternal  = Event(auditevent.AuditTokenExchangeSubjectTokenExternal)
	TokenExchangeActorTokenExternal    = Event(auditevent.AuditTokenExchangeActorTokenExternal)
	TokenExchangeSubjectTokenInvalid   = Event(auditevent.AuditTokenExchangeSubjectTokenInvalid)
	TokenExchangeRefreshIssued         = Event(auditevent.AuditTokenExchangeRefreshIssued)
	TokenExchangeSelfExchange          = Event(auditevent.AuditTokenExchangeSelfExchange)

	// TokenExchangeSubjectTokenRegistryError fires when the in-tree
	// RFC 8693 handler could not judge a subject_token (or actor_token)
	// because a store or the subject projection failed. The request is
	// answered server_error and also raises [EndpointServerError]; this
	// event names the token it happened to. Error-level: a healthy
	// deployment should never emit it. Extras carry: reason
	// ("registry_error", "store_error" or "subject_projection"),
	// is_subject (true for subject_token, false for actor_token).
	TokenExchangeSubjectTokenRegistryError = Event(auditevent.AuditTokenExchangeSubjectTokenRegistryError)

	// TokenExchangeIDJAGIssued fires when the token-exchange handler
	// issues an Identity Assertion JWT Authorization Grant under
	// op.WithIDJAGIssuance.
	//
	// Experimental: tracks an IETF draft, so the event MAY change in a
	// minor release on a wire-incompatible draft bump.
	TokenExchangeIDJAGIssued = Event(auditevent.AuditTokenExchangeIDJAGIssued)
)

// Client credentials grant events. Fire from the token endpoint's
// RFC 6749 §4.4 grant.
const (
	// ClientCredentialsGranted fires when the grant issues an access
	// token.
	//
	// Stable since v1.6.
	ClientCredentialsGranted = Event(auditevent.AuditClientCredentialsGranted)

	// ClientCredentialsRejected fires when an authenticated client's
	// request is refused. Extras["reason"] names the check that failed
	// (public_client, scope, resource, authorization_details, binding,
	// issuance_fault).
	//
	// Stable since v1.6.
	ClientCredentialsRejected = Event(auditevent.AuditClientCredentialsRejected)
)

// JWT bearer grant events. Fire from the token endpoint's RFC 7523
// grant enabled by op.WithJWTBearerGrant.
const (
	// JWTBearerGranted fires when an assertion is redeemed for an
	// access token.
	//
	// Stable since v1.5.
	JWTBearerGranted = Event(auditevent.AuditJWTBearerGranted)

	// JWTBearerRejected fires when an assertion is refused.
	// Extras["reason"] names the verification stage that failed (parse,
	// issuer, typ, signature, claims, idjag, replay), so an operator can
	// tell a misconfigured issuer from a replayed assertion.
	//
	// Stable since v1.5.
	JWTBearerRejected = Event(auditevent.AuditJWTBearerRejected)
)

// Client ID Metadata Document events. Fire when the OP resolves a
// URL-form client_id through op.WithClientIDMetadataDocuments.
const (
	// CIMDFetched fires when a client ID metadata document is
	// fetched and validated.
	//
	// Experimental: tracks an IETF draft, so the event MAY change in a
	// minor release on a wire-incompatible draft bump.
	CIMDFetched = Event(auditevent.AuditCIMDFetched)

	// CIMDFetchFailed fires when the fetch or validation of a
	// client ID metadata document fails. Extras["reason"] is one of
	// status, network, too_large, content_type, json, validation; for
	// validation, Extras["error_code"] carries the validation error code.
	//
	// Experimental: tracks an IETF draft, so the event MAY change in a
	// minor release on a wire-incompatible draft bump.
	CIMDFetchFailed = Event(auditevent.AuditCIMDFetchFailed)

	// CIMDClientDenied fires when op.ClientIDMetadataDocuments.Allow
	// refuses a client_id URL.
	//
	// Experimental: tracks an IETF draft, so the event MAY change in a
	// minor release on a wire-incompatible draft bump.
	CIMDClientDenied = Event(auditevent.AuditCIMDClientDenied)
)

// Shared Signals Framework transmitter events. Fire when the OP runs as
// an SSF 1.0 transmitter under op.WithSharedSignals. None of them updates
// a metric.
const (
	// SSFStreamCreated fires when a receiver creates its stream.
	//
	// Stable since v1.5.
	SSFStreamCreated = Event(auditevent.AuditSSFStreamCreated)

	// SSFStreamUpdated fires when a receiver updates, replaces or
	// changes the status of its stream.
	//
	// Stable since v1.5.
	SSFStreamUpdated = Event(auditevent.AuditSSFStreamUpdated)

	// SSFStreamDeleted fires when a receiver deletes its stream,
	// dropping every event still queued for it.
	//
	// Stable since v1.5.
	SSFStreamDeleted = Event(auditevent.AuditSSFStreamDeleted)

	// SSFSETEnqueued fires when a Security Event Token is queued
	// for a stream.
	//
	// Stable since v1.5.
	SSFSETEnqueued = Event(auditevent.AuditSSFSETEnqueued)

	// SSFEnqueueFailed fires when a security event could not be
	// queued for its receivers. The operation that raised the event is
	// not failed. Extras["reason"] names the cause; fanout_capacity
	// means the subject had more receivers than one fan-out reads.
	//
	// Stable since v1.5.
	SSFEnqueueFailed = Event(auditevent.AuditSSFEnqueueFailed)

	// SSFPushDelivered fires when a receiver accepts a pushed SET
	// with 202.
	//
	// Stable since v1.5.
	SSFPushDelivered = Event(auditevent.AuditSSFPushDelivered)

	// SSFPushRejected fires when a receiver answers a pushed SET
	// with 400. The SET is dropped without a retry. Extras["err"] is the
	// error code the receiver sent.
	//
	// Stable since v1.5.
	SSFPushRejected = Event(auditevent.AuditSSFPushRejected)

	// SSFPushRetried fires when a push does not end in 202 or 400 (any
	// other status, or a transport failure) and the SET is rescheduled.
	// Extras["failure_stage"] is delivery, delivery_blocked,
	// delivery_status or delivery_timeout, as in
	// [LogoutBackChannelFailed]; the error itself goes to the operational
	// logger. [SSFPushRejected] (delivery_status) and the
	// [SSFPushAbandoned] after a last retry carry it too.
	//
	// Stable since v1.5.
	SSFPushRetried = Event(auditevent.AuditSSFPushRetried)

	// SSFPushAbandoned fires when a SET is dropped after its last
	// retry, when its stream's authorization header can no longer be
	// unsealed (Extras["reason"] = "seal"), or when its claims cannot be
	// signed (Extras["reason"] = "claims").
	//
	// Stable since v1.5.
	SSFPushAbandoned = Event(auditevent.AuditSSFPushAbandoned)

	// SSFPollSETError fires when a polling receiver reports a SET
	// it could not process (RFC 8936 setErrs). The SET is dropped.
	//
	// Stable since v1.5.
	SSFPollSETError = Event(auditevent.AuditSSFPollSETError)
)

// Provider lifecycle events.
const (
	// StartupProfile fires once from op.New, after validation
	// succeeds and before the op.Provider is returned. It records the
	// security posture the deployment declared and what that
	// declaration resolved to, so an operator can answer "which
	// profile is this OP running" from the audit stream and every
	// later per-request record has a configuration to be read
	// against.
	//
	// Extras carry the declared axes — profiles (in declaration order),
	// features and grants (in resolved order, including the flags a
	// profile auto-enabled and the default grant set), each a string
	// slice of the canonical identifiers. An extension switched on by its
	// own option is a feature too: rar, grant_management,
	// dynamic_registration, shared_signals, client_id_metadata_document.
	// They are followed by the resolved
	// policy: pkce_required, par_required,
	// state_or_nonce_required, nonce_required, https_redirect_required
	// (false when op.WithAllowLocalhostRedirectURIs lifts the profile's
	// rule for web clients), sender_constrained
	// ("dpop", "mtls", "dpop+mtls", or "" when bearer tokens are
	// permitted), client_auth_methods (the set the runtime actually
	// enforces, which may be narrower than the profile permits; empty
	// means no profile narrowed it), access_token_ttl_seconds,
	// access_token_format, access_token_revocation ("grant_tombstone",
	// "jti_registry", or "none" when an issued JWT stays valid until it
	// expires), refresh_token_ttl_seconds,
	// refresh_grace_period_seconds, refresh_rotation (false when the
	// profile keeps one refresh token for its lifetime instead of
	// rotating it on every use), dpop_nonce_required,
	// signed_request_object_required, signed_backchannel_request_required,
	// jarm_required, signed_introspection_required,
	// insecure_backchannel_logout_for_dev,
	// insecure_shared_signals_push_for_dev.
	//
	// The event rides the audit emitter rather than the operational
	// logger: the two are structurally separate so audit records
	// never leak into the operational stream, and this record is the
	// anchor of the audit stream. A Provider built with neither
	// op.WithAuditLogger nor op.WithLogger emits nothing.
	StartupProfile = Event(auditevent.AuditStartupProfile)
)
