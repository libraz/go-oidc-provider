package endpointsupport

import (
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/mtls"
)

// ExtractMTLSThumbprint returns the SHA-256 thumbprint of the inbound mTLS
// leaf certificate. It returns ("", true) when v is nil or the request did
// not present a certificate at all; a certificate that was presented but
// unusable writes the wire error and returns ("", false), so the caller
// fails closed instead of silently treating the request as unbound.
//
// emitter and site describe the endpoint for the event a failure inside the
// OP raises; see [WriteClientCertError].
func ExtractMTLSThumbprint(
	w http.ResponseWriter,
	r *http.Request,
	v *mtls.Verifier,
	emitter audit.Emitter,
	site ServerFault,
) (string, bool) {
	if v == nil {
		return "", true
	}
	thumb, err := v.ThumbprintFromRequest(r)
	if err != nil {
		if errors.Is(err, mtls.ErrNoClientCert) {
			return "", true
		}
		WriteClientCertError(w, r, err, emitter, site)
		return "", false
	}
	return thumb, true
}

// WriteClientCertError translates an mtls.Err* sentinel raised while
// reading the client certificate onto the wire: invalid_request for a
// certificate that could not be parsed, invalid_client (RFC 8705 §3) for
// one that failed chain validation against the configured trust anchors,
// and server_error otherwise. The last case raises the event of site, which
// names the endpoint and the client; stage and cause are filled in here.
func WriteClientCertError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
	emitter audit.Emitter,
	site ServerFault,
) {
	switch {
	case errors.Is(err, mtls.ErrCertMalformed):
		WriteOAuthError(w, http.StatusBadRequest, ErrInvalidRequest, "client certificate malformed")
	case errors.Is(err, mtls.ErrCertUntrusted):
		WriteInvalidClient(w, usedBasicAuth(r), "client certificate is not trusted")
	default:
		site.Stage, site.Err = auditevent.StageClientCertificateRead, err
		FailServerError(r.Context(), w, emitter, site)
	}
}
