package tokenexchange

import (
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
)

// wireError is the local error shape that satisfies the structural
// op.Error contract (OAuthCode + WriteOAuthError). The public op.Error
// type is owned by the op package; internal/* cannot import op so we
// emit values whose dispatch through the tokenendpoint wire writer
// goes through the same opErrorWriter interface check.
type wireError struct {
	code        string
	description string
	// cause is what failed inside the OP; it never reaches the wire.
	cause error
}

// Unwrap exposes the cause of a server_error.
func (e *wireError) Unwrap() error { return e.cause }

// Error implements the error interface in the canonical
// "<code>: <description>" shape op.Error.Error uses.
func (e *wireError) Error() string {
	if e.description == "" {
		return e.code
	}
	return e.code + ": " + e.description
}

// OAuthCode returns the wire code so the handler-side oauthCoded
// detection picks the value up.
func (e *wireError) OAuthCode() string {
	return e.code
}

// WriteOAuthError renders the receiver as an RFC 6749 §5.2 envelope.
// The signature mirrors the public op.Error.WriteOAuthError so the
// tokenendpoint wire writer's opErrorWriter assertion fires.
func (e *wireError) WriteOAuthError(w http.ResponseWriter) {
	status := http.StatusBadRequest
	switch {
	case e.code == endpointsupport.ErrInvalidClient:
		status = http.StatusUnauthorized
	case isFaultCode(e.code):
		status = http.StatusInternalServerError
	}
	endpointsupport.WriteOAuthError(w, status, e.code, e.description)
}

// isFaultCode reports whether code names a failure of the operator's side,
// which the public op.Error answers with a 500, and not a refusal.
func isFaultCode(code string) bool {
	return code == endpointsupport.ErrServerError || code == "temporarily_unavailable" || code == "configuration_error"
}

// invalidRequest builds an invalid_request wireError.
func invalidRequest(description string) error {
	return &wireError{code: endpointsupport.ErrInvalidRequest, description: description}
}

// invalidGrant builds an invalid_grant wireError.
func invalidGrant(description string) error {
	return &wireError{code: endpointsupport.ErrInvalidGrant, description: description}
}

// invalidScope builds an invalid_scope wireError.
func invalidScope(description string) error {
	return &wireError{code: endpointsupport.ErrInvalidScope, description: description}
}

// serverError builds a server_error wireError for a failure inside the OP.
func serverError(cause error) error {
	return &wireError{code: endpointsupport.ErrServerError, cause: cause}
}

// invalidTarget builds an invalid_target wireError. RFC 8707 §4 named
// the code; the dispatcher's wire writer recognises it without further
// translation.
func invalidTarget(description string) error {
	return &wireError{code: endpointsupport.ErrInvalidTarget, description: description}
}

// accessDenied builds an access_denied wireError for an issuance the
// embedder's policy refused.
func accessDenied(description string) error {
	return &wireError{code: endpointsupport.ErrAccessDenied, description: description}
}

// invalidClient builds an invalid_client wireError, written with 401.
func invalidClient(description string) error {
	return &wireError{code: "invalid_client", description: description}
}
