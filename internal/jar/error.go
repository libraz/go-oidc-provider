package jar

import (
	"errors"
	"net/http"
)

// Sentinel errors returned by [Parse], [Verifier.Verify], and [Merge].
// The HTTP layer maps these onto the OAuth wire codes
// "invalid_request_object" / "invalid_request" / "request_uri_not_supported"
// rather than echoing the wrapped cause; the surface visible to the
// client stays opaque while logs retain full diagnostic detail via
// [errors.Unwrap].
//
// Callers MUST branch on these via [errors.Is]; string-matching the
// wrapped cause is forbidden because the wrapped error originates in
// third-party JOSE machinery whose wording is not stable across
// versions.
var (
	// ErrParse signals that the input is not a syntactically valid
	// compact-serialised JWS, that its header is malformed, or that
	// the embedded payload could not be decoded as JSON. Pre-signature
	// failures converge on this sentinel.
	ErrParse = errors.New("jar: request object malformed")

	// ErrAlgNotAllowed signals that the JWS "alg" header advertises a
	// value outside the OP-wide allow-list or outside the per-client
	// pin in [op/store.Client.RequestObjectSigningAlg].
	ErrAlgNotAllowed = errors.New("jar: alg not allowed")

	// ErrSigInvalid signals that the JWS signature did not verify
	// against any candidate key in the resolved client keyset, including
	// when every key there is unusable for it (RFC 7517 "use" / "alg",
	// key shape).
	ErrSigInvalid = errors.New("jar: signature invalid")

	// ErrIssMismatch signals that the request object's "iss" claim is
	// missing or differs from the wire-level client_id. RFC 9101 §10.2
	// requires iss == client_id.
	ErrIssMismatch = errors.New("jar: iss does not match client_id")

	// ErrAudMismatch signals that the request object's "aud" claim is
	// missing or does not contain the OP issuer URL. FAPI 2.0 Message
	// Signing §5.3.1 mandates the audience check.
	ErrAudMismatch = errors.New("jar: aud does not match OP issuer")

	// ErrExpired signals that the "exp" claim is missing or already
	// past relative to the verifier's clock.
	ErrExpired = errors.New("jar: request object expired")

	// ErrNotYetValid signals that the "nbf" claim or the "iat" claim
	// is in the future beyond the verifier's tolerance window.
	ErrNotYetValid = errors.New("jar: request object not yet valid")

	// ErrClientIDMismatch signals that the wire-level client_id does
	// not match the value carried in the request object. RFC 9101
	// §6.1 requires the two to agree.
	ErrClientIDMismatch = errors.New("jar: client_id mismatch between wire and request object")

	// ErrNestedRequest signals that the request object itself carries
	// a "request" or "request_uri" claim. RFC 9101 §6.1 forbids
	// nesting; rejecting structurally also closes a recursive-fetch
	// vector at the request_uri endpoint.
	ErrNestedRequest = errors.New("jar: request object must not contain request or request_uri")

	// ErrTypeInvalid signals that the JWS protected header "typ" is
	// present but is not the RFC 9101 request-object media type. A
	// missing typ is accepted: RFC 9101 §6.1 recommends the header
	// rather than requiring it. Enforcing the value when it IS
	// present prevents cross-JWT confusion with other client-signed
	// JWTs that may reuse the same key material.
	ErrTypeInvalid = errors.New("jar: request object typ invalid")

	// ErrJWKSFetch signals that the client's keyset could not be
	// retrieved from [op/store.Client.JWKsURI]. Wraps the underlying
	// transport / parse error.
	ErrJWKSFetch = errors.New("jar: jwks fetch failed")

	// ErrKeySourceUnavailable signals a server-side fault resolving the
	// client's keyset (fetch capacity exhausted, a transient upstream
	// failure). The request object may be valid, so endpoints answer it
	// as a retryable server error, not invalid_request_object.
	ErrKeySourceUnavailable = errors.New("jar: client key source unavailable")

	// ErrReplayStoreUnavailable signals that the replay mark of the
	// request object's "jti" could not be written. The object is valid as
	// far as it was checked and is not used up.
	ErrReplayStoreUnavailable = errors.New("jar: replay store unavailable")

	// ErrNoMatchingJWK signals that the verifier found no key in the
	// client's keyset bearing the JWS "kid" header, or an empty keyset.
	ErrNoMatchingJWK = errors.New("jar: no matching jwk")

	// ErrJWKSConfigured signals that the client carries neither an
	// inline JWKs nor a JWKsURI, so the OP cannot verify a signed
	// request object on its behalf. Surfaced at the verifier so the
	// HTTP layer can return invalid_request_object rather than
	// 500-ing.
	ErrJWKSConfigured = errors.New("jar: client has no JWKs or JWKsURI")

	// ErrJTIMissing signals that the request object lacks a "jti"
	// claim under the strict default. RFC 9101 §10.8 names jti as
	// the replay-defence anchor; the verifier therefore rejects
	// jti-less request objects unless [VerifierConfig.AllowMissingJTI]
	// is set to admit legacy RPs.
	ErrJTIMissing = errors.New("jar: request object missing jti")

	// ErrIATMissing signals that the request object lacks an "iat"
	// claim and the verifier was constructed with [VerifierConfig.RequireIAT].
	// RFC 9101 §6.1 marks "iat" optional; FAPI-CIBA Profile §5.2.2
	// promotes it to MUST, and the FAPI-CIBA-aware OP wiring sets
	// the flag accordingly.
	ErrIATMissing = errors.New("jar: request object missing iat")

	// ErrJTIReplayed signals that the request object's "jti" claim
	// has already been consumed within the configured window. The
	// HTTP layer maps this onto invalid_request_object so an
	// attacker observing a replay attempt cannot distinguish it from
	// a malformed object via the error code.
	ErrJTIReplayed = errors.New("jar: request object jti already consumed")

	// ErrEncryptionUnsupported signals that the wire raw is a JWE
	// (5-segment compact form) but the verifier was constructed
	// without an [EncryptionResolver]. The OP cannot decrypt the
	// request object, so the only honest wire code is
	// invalid_request_object — the client presented a shape the OP
	// is not configured to accept.
	ErrEncryptionUnsupported = errors.New("jar: encrypted request objects are not supported")

	// ErrEncryptionAlgNotAllowed signals that the JWE protected
	// header carries an `alg` or `enc` outside the OP allow-list
	// (RFC 7518 §4 / §5 narrowed by the supported list — see
	// internal/jose.AllowedJWEAlgs / internal/jose.AllowedJWEEncs).
	// The class is collapsed because an attacker probing for sub-
	// causes through the wire response would learn nothing useful;
	// log readers see the wrapped detail via [errors.Unwrap].
	ErrEncryptionAlgNotAllowed = errors.New("jar: request object enc/alg not allowed")

	// ErrDecryptFailed signals that JWE decryption failed for a reason
	// the OP MUST NOT distinguish on the wire — wrong key, modified
	// ciphertext, mismatched tag, or unknown kid all converge here so
	// timing / oracle leaks cannot help an attacker enumerate the OP's
	// encryption keyset.
	ErrDecryptFailed = errors.New("jar: request object decryption failed")
)

// OAuth wire codes [WireError] classifies request-object failures onto.
const (
	// CodeServerError marks a fault on the OP's side (key source down).
	CodeServerError = "server_error"
	// CodeInvalidRequest marks a request whose parameters disagree, such
	// as a client_id that differs between the wire and the object.
	CodeInvalidRequest = "invalid_request"
	// CodeInvalidRequestObject marks a request object that failed
	// parsing, signature or claim validation (RFC 9101 §6.2).
	CodeInvalidRequestObject = "invalid_request_object"
)

// WireError maps a request-object failure onto the HTTP status and OAuth
// error code every JAR-consuming endpoint answers with: a key-source
// fault is 503 [CodeServerError], a replay-store fault is 500
// [CodeServerError], a client_id mismatch is 400
// [CodeInvalidRequest], and everything else is 400
// [CodeInvalidRequestObject]. Endpoints whose spec lacks a code
// collapse it at the call site.
func WireError(err error) (status int, code string) {
	switch {
	case errors.Is(err, ErrKeySourceUnavailable):
		return http.StatusServiceUnavailable, CodeServerError
	case errors.Is(err, ErrReplayStoreUnavailable):
		return http.StatusInternalServerError, CodeServerError
	case errors.Is(err, ErrClientIDMismatch):
		return http.StatusBadRequest, CodeInvalidRequest
	default:
		return http.StatusBadRequest, CodeInvalidRequestObject
	}
}
