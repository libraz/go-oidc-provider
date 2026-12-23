package introspectendpoint

import (
	"context"
	"fmt"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// jwtMediaType is the wire content-type RFC 9701 §4 mandates for JWT
// introspection responses. The "+jwt" suffix tells the RP this is a
// compact-serialised JWS, not a JSON document.
const jwtMediaType = "application/token-introspection+jwt"

// jsonMediaType is the legacy JSON content-type the negotiator
// compares against when ranking the Accept header. Pulled into a
// constant so the parser cannot drift from the writer.
const jsonMediaType = "application/json"

// jwtTyp is the JWS header "typ" RFC 9701 §4 mandates. Aligns the
// header with the body media type so a JWT pulled out of context still
// self-describes.
const jwtTyp = "token-introspection+jwt"

// shouldEmitJWT applies the RFC 9701 §5 negotiation rule. The signer
// must be configured AND any one of:
//
//   - [Deps.RequireSignedIntrospection] is true (FAPI 2.0 Message
//     Signing §5: profile forces JWT regardless of client metadata or
//     Accept).
//   - The client has preregistered an introspection_signed_response_alg.
//   - The client has preregistered introspection_encrypted_response_alg.
//   - The Accept header prefers the JWT media type.
//
// The profile-force check sits ahead of the per-client metadata check
// so a client that did not preregister an alg cannot use a JSON-asking
// Accept header to slip past a profile that forbids unsigned
// introspection.
func shouldEmitJWT(deps Deps, client *store.Client, accept string) bool {
	if deps.SigningKey.Signer == nil {
		return false
	}
	if deps.RequireSignedIntrospection {
		return true
	}
	if client.IntrospectionSignedResponseAlg != "" && client.IntrospectionSignedResponseAlg != "none" {
		return true
	}
	if client.IntrospectionEncryptedResponseAlg != "" {
		return true
	}
	return endpointsupport.PrefersJWT(accept, jwtMediaType)
}

// signIntrospectionJWT serialises body as the RFC 9701 §4 JWT
// envelope signed with deps.SigningKey. The function returns an
// error only on key/encoder faults; payload validation already
// happened on the JSON path.
func signIntrospectionJWT(deps Deps, audience string, body response) (string, error) {
	// Build the claim bundle: top-level iss/aud/iat plus the
	// token_introspection object whose fields mirror the JSON
	// response shape exactly (omitempty preserved).
	claims := map[string]any{
		"iss":                 deps.Issuer,
		"aud":                 audience,
		"iat":                 deps.now().UTC().Unix(),
		"token_introspection": body,
	}
	signer, err := tokens.NewSigner(deps.SigningKey, jwtTyp)
	if err != nil {
		return "", fmt.Errorf("introspect: build signer: %w", err)
	}
	out, err := jose.SerializeClaims(signer, claims)
	if err != nil {
		return "", fmt.Errorf("introspect: sign jwt: %w", err)
	}
	return out, nil
}

// writeJWTResponse emits the RFC 9701 §4 envelope. Cache-Control is
// stamped so the JWT path matches the JSON path. A signing failure
// collapses onto the 500 error envelope: an unsigned wire body is
// unsafe under FAPI and the spec does not define a 5xx error format
// for the JWT path.
//
// When the authenticated client registered
// introspection_encrypted_response_alg / _enc (RFC 9701 §5) the signed
// envelope is wrapped in a JWE addressed to the RP's `use=enc` key
// before reaching the wire. A resolution / encryption failure also
// collapses onto the 500 envelope: silently emitting a signed-only
// body when the client opted into encryption is a confidentiality
// downgrade, so the path treats encryption faults the same as signing
// faults.
func writeJWTResponse(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	client *store.Client,
	audience string,
	body response,
) bool {
	signed, err := signIntrospectionJWT(deps, audience, body)
	if err != nil {
		endpointsupport.FailServerError(ctx, w, deps.auditEmitter(), endpointsupport.ServerFault{
			Endpoint: auditevent.EndpointIntrospection, Stage: auditevent.StageResponseSign, ClientID: client.ID, Err: err,
		})
		return false
	}
	out, err := maybeEncryptIntrospection(ctx, deps, client, signed)
	if err != nil {
		endpointsupport.FailServerError(ctx, w, deps.auditEmitter(), endpointsupport.ServerFault{
			Endpoint: auditevent.EndpointIntrospection, Stage: auditevent.StageResponseEncrypt, ClientID: client.ID, Err: err,
		})
		return false
	}
	httpx.StampNoStore(w)
	w.Header().Set("Content-Type", jwtMediaType)
	w.WriteHeader(http.StatusOK)
	// out is a compact JWS or JWE produced by the OP's own JOSE
	// pipeline (sign + optional nested JWE wrap). Content-Type pins
	// it as application/token-introspection+jwt (RFC 9701 §5); the
	// taint gosec sees through client.* metadata is allow-list
	// validated by clientencjwks.ResolveRecipient before reaching
	// the encrypter.
	_, _ = w.Write([]byte(out)) //nolint:gosec // G705: JOSE output, JWT Content-Type, no HTML surface.
	return true
}
