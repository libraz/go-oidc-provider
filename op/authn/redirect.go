package authn

import (
	"context"
	"net/netip"
	"net/url"
	"time"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

// Redirector is the protocol side of a step that sends the browser to an
// external URL and completes when the browser returns to the OP callback.
// The OP owns the browser round trip; the Redirector owns the upstream
// protocol (authorization URL, token exchange, identity checks).
//
// Before Callback runs, the OP has verified that the same browser returned
// to the same interaction and the same step, that the kind, state and expiry
// match, and has claimed the state. Callback runs at most once per state.
//
// Errors returned from AuthorizeURL and Callback are classified as follows:
//
//	Source        Return value                  Outcome
//	Callback      a Result                      factor completes (after the Result checks)
//	Callback      ErrFactorDenied               authorization ends with error=access_denied at the RP
//	Callback      ErrFactorAbort                4xx
//	Callback      ErrFactorRetry                counted when CountFailures is set, then ends like Abort (no prompt to re-present)
//	Callback      any other error               5xx
//	AuthorizeURL  wraps ErrFactorAbort          4xx
//	AuthorizeURL  any other error, or an        5xx
//	              invalid URL
//
// A Result returned from Callback is rejected as ErrFactorAbort when its
// AuthTime is zero, later than the current time plus 60 seconds, or, when
// ReauthRequired was set, earlier than the redirect's issue time minus 60
// seconds. The usual Result rules (a subject for a primary step, UserVerified
// at AAL3) apply as for any factor.
//
// The subject MUST exist in the user store by the time the sign-in ends; a
// subject the store answers with store.ErrNotFound is refused. Creating the
// account inside Callback is the supported way to sign in a first-time user.
//
// The callback request line carries the upstream "code" in its query, so the
// embedder's access logs see it. The code is single-use and bound to the PKCE
// verifier the OP holds, but log retention should be set accordingly.
//
// Implementations MUST be safe for concurrent use.
//
// Stable since v1.6.
type Redirector interface {
	// Type identifies the factor. It MUST be unique among the registered
	// factors, as for [Authenticator.Type].
	Type() FactorType

	// AAL is the assurance level recorded when Callback succeeds. Callback
	// MUST verify that the upstream authentication reached it.
	AAL() AAL

	// AMR returns the RFC 8176 authentication method reference recorded on
	// success, or "". Unregistered values are dropped.
	AMR() string

	// AuthorizeURL builds the upstream authorization URL. See
	// [RedirectInput] for what the URL MUST carry and [RedirectTarget] for
	// what it may return. The URL's host MUST be listed in
	// op.StepRedirect.AllowedHosts.
	AuthorizeURL(ctx context.Context, in RedirectInput) (RedirectTarget, error)

	// Callback completes the step from the upstream response in in.Query.
	// It returns the authenticated [interaction.Result], or one of the
	// sentinels listed on [Redirector]. It runs at most once per state.
	Callback(ctx context.Context, in CallbackInput) (interaction.Result, error)
}

// RedirectInput is what the OP hands to [Redirector.AuthorizeURL].
//
// Stable since v1.6.
type RedirectInput struct {
	// Subject is the subject an earlier step bound, or "" at the first
	// factor of a chain.
	Subject string

	// ClientID is the client_id of the relying party that started the
	// authorization request.
	ClientID string

	// AuthTime is the reference time of the attempt, as in [BeginInput].
	AuthTime time.Time

	// RequestedScopes is the scope list of the authorization request.
	RequestedScopes []string

	// Client is the read-only projection of the requesting client.
	Client interaction.ClientView

	// RemoteIP is the client address of the request that started the
	// interaction. It is the zero value when unknown.
	RemoteIP netip.Addr

	// State is a 43-character base64url value. The returned URL MUST carry
	// it as the only "state" parameter, unmodified.
	State string

	// CodeChallenge is the S256 challenge of a verifier the OP holds. The
	// returned URL MUST carry it as the only "code_challenge" together with
	// the only "code_challenge_method=S256".
	CodeChallenge string

	// CallbackURL is the absolute OP callback URL for this step. Register it
	// with the upstream as the redirect_uri. Upstreams must use
	// response_mode=query; PAR and JAR upstreams, which keep state and
	// code_challenge out of the URL, are not supported.
	CallbackURL string

	// ReauthRequired is true when the login must be fresh (prompt=login, a
	// max_age the OP session does not meet, or an insufficient acr). Forward
	// it upstream as prompt=login or max_age=0. An ordinary first sign-in
	// leaves it false, so the upstream may answer from its own session.
	ReauthRequired bool
}

// RedirectTarget is what [Redirector.AuthorizeURL] returns.
//
// Stable since v1.6.
type RedirectTarget struct {
	// URL is the absolute https upstream authorization URL. It is rejected
	// unless it carries the State and CodeChallenge of [RedirectInput] as
	// described there, names a host in op.StepRedirect.AllowedHosts, and
	// has no userinfo and no fragment. It is at most 8192 bytes.
	URL string

	// Scratch is kept server-side and handed back in
	// [CallbackInput.Scratch]; a nonce or the requested acr_values fit
	// here. It is at most 16 KiB and may be nil.
	Scratch []byte
}

// CallbackInput is what the OP hands to [Redirector.Callback].
//
// Stable since v1.6.
type CallbackInput struct {
	// Subject is the subject an earlier step bound, or "" at the first
	// factor of a chain.
	Subject string

	// ClientID is the client_id of the relying party that started the
	// authorization request.
	ClientID string

	// AuthTime is the reference time of the attempt, as in [BeginInput].
	AuthTime time.Time

	// RequestedScopes is the scope list of the authorization request.
	RequestedScopes []string

	// Client is the read-only projection of the requesting client.
	Client interaction.ClientView

	// RemoteIP is the client address of the request that started the
	// interaction, as in [ContinueInput]; it is not the address of the
	// callback request.
	RemoteIP netip.Addr

	// Query is the callback query, unmodified. Checking the upstream "iss"
	// (RFC 9207) and any "error" response is the Redirector's job.
	Query url.Values

	// CodeVerifier is the PKCE verifier matching the challenge in
	// [RedirectInput.CodeChallenge]. Send it as code_verifier at the
	// upstream token endpoint.
	CodeVerifier string

	// Scratch is the [RedirectTarget.Scratch] returned by AuthorizeURL.
	Scratch []byte
}
