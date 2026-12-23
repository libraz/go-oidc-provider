// Package tokenendpoint implements the OAuth 2.0 / OpenID Connect token
// endpoint (RFC 6749 §3.2, OpenID Connect Core 1.0 §3.1.3.3).
//
// The handler returned by [Handler] dispatches on the "grant_type" form
// parameter. The built-in grants are authorization_code, refresh_token,
// client_credentials, urn:ietf:params:oauth:grant-type:device_code,
// urn:openid:params:grant-type:ciba and
// urn:ietf:params:oauth:grant-type:jwt-bearer; every other value goes to
// the grants registered through [op.WithCustomGrant] and
// [op.WithTokenExchangeGrant], and one nothing serves is answered with
// "unsupported_grant_type" and HTTP 400.
//
// Two behaviours follow the active profile:
//
//   - authorization_code: a code issued with a code_challenge is redeemed
//     only with its code_verifier. Whether a request may omit PKCE is
//     decided at /authorize, not here.
//   - refresh_token (RFC 6749 §6): an exchange rotates the presented token
//     (RFC 9700 §2.2.2) unless [Deps.RefreshTokenRotationDisabled] is set.
//     The id_token is re-issued only when the originating grant carried the
//     "openid" scope.
//
// # Layering
//
// The handler is a thin orchestration over four collaborators:
//
//   - internal/clientauth for client authentication;
//   - internal/grants/* for the authorization rules and state transitions
//     of each grant;
//   - internal/tokens for JWS minting (id_token + access_token);
//   - [op/store] substores for persistence.
//
// The handler never reads the wall clock directly; the [Deps.Clock] field
// is threaded through to the grant exchangers and the token signer so
// tests can pin "now" deterministically.
//
// # Error envelope
//
// Errors are emitted in the RFC 6749 §5.2 shape:
//
//	{"error": "invalid_grant", "error_description": "..."}
//
// Cache-Control: no-store and Pragma: no-cache headers are stamped on
// every response (success + error) per RFC 6749 §5.1. The handler maps
// the sentinel errors exposed by the grant packages onto wire codes
// without leaking which sub-case triggered the rejection.
package tokenendpoint
