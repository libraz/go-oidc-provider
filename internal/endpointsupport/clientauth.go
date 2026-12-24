// Package endpointsupport collects helpers that the OP's HTTP endpoints
// share. The package exists to deduplicate the near-identical client
// authentication, bearer extraction, audit-emit, and error-response code
// paths that the introspect / revoke / registration / userinfo handlers
// were each carrying their own copies of. The helpers stay deliberately
// orthogonal: each endpoint composes them the way its wire contract
// requires, rather than calling a single "do everything" function whose
// behaviour depends on a half-dozen flags.
//
// The package only depends on net/http, internal/audit, internal/auditevent,
// internal/clientauth, internal/httpx, internal/mtls, and op/store so it can be
// imported from any endpoint package without an import cycle.
package endpointsupport

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/op/store"
)

// AuthenticateOpts bundles the configuration the [AuthenticateClient]
// helper needs. Each endpoint supplies its own value once at startup;
// the helper is otherwise stateless.
type AuthenticateOpts struct {
	// Clients is the read-only client registry consulted to resolve the
	// id carried by the credentials. A nil value collapses every request
	// onto the "client not found" path so a misconfigured handler never
	// silently accepts a request.
	Clients store.ClientStore

	// SecretVerifier verifies confidential-client secrets. A nil value
	// installs the library default ([clientauth.Argon2id]).
	SecretVerifier clientauth.SecretVerifier

	// AssertionVerifier verifies private_key_jwt assertions. A nil value
	// disables private_key_jwt support: requests that arrive with a
	// "client_assertion" parameter are rejected as invalid_client.
	AssertionVerifier clientauth.AssertionVerifier

	// CertificateVerifier verifies the RFC 8705 §2 methods
	// (tls_client_auth, self_signed_tls_client_auth). Nil rejects a
	// client registered for either as invalid_client.
	CertificateVerifier clientauth.CertificateVerifier

	// AllowedMethods optionally restricts which client authentication
	// methods the endpoint accepts. An empty slice admits every method
	// the parser supports.
	AllowedMethods []clientauth.Method

	// Now is the request's wall-clock reading. It bounds the window in
	// which a client's previous secret is still accepted; the zero value
	// accepts the current secret only.
	Now time.Time

	// Audit receives the event raised when a client authenticates with its
	// previous secret, and the one raised when the check fails for a reason
	// inside the OP. A nil value collapses onto [audit.Discard]. The event
	// of refused credentials stays with the caller's onFailure hook.
	Audit audit.Emitter

	// Endpoint names the calling endpoint in the event raised when
	// authentication or the DPoP gate around it fails for a reason inside
	// the OP.
	Endpoint auditevent.Endpoint
}

// AuthenticateClient resolves the client credentials carried by the
// request, looks the client up in opts.Clients, and verifies the
// credentials. The function is the consolidated form of the
// authenticate() helpers that introspect / revoke each carried — the
// caller layers in audit hooks (via [EmitAuthnFailure]) according to
// its own audit contract.
//
// On every failure path the helper writes the response envelope (via
// [WriteAuthnError]) and returns ok=false so the caller only checks
// the bool. On success the resolved [*store.Client] and [*clientauth.Credentials]
// are returned and the caller proceeds.
//
// usedBasic mirrors the value the handler computes from
// r.Header.Get("Authorization"); it is hoisted here because the caller
// typically needs it for its own audit reasoning before invoking the
// helper.
func AuthenticateClient(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	opts AuthenticateOpts,
	onFailure func(creds *clientauth.Credentials, err error),
) (*store.Client, *clientauth.Credentials, bool) {
	creds, err := clientauth.Parse(r)
	usedBasic := usedBasicAuth(r)
	if err != nil {
		if onFailure != nil {
			onFailure(nil, err)
		}
		failAuthn(ctx, w, opts, "", err, usedBasic)
		return nil, nil, false
	}
	if creds.Method == clientauth.MethodPrivateKeyJWT && opts.AssertionVerifier == nil {
		if onFailure != nil {
			onFailure(creds, errPrivateKeyJWTDisabled)
		}
		WriteInvalidClient(w, usedBasic, "private_key_jwt is not enabled")
		return nil, nil, false
	}
	client, verified, err := resolveAndVerifyClient(ctx, r, creds, opts)
	if err != nil {
		if onFailure != nil {
			onFailure(creds, err)
		}
		failAuthn(ctx, w, opts, creds.ClientID, err, usedBasic)
		return nil, nil, false
	}
	if verified.PreviousSecret {
		emitPreviousSecretUsed(ctx, opts.Audit, client.ID, verified.Method)
	}
	return client, creds, true
}

// failAuthn answers a failed client authentication and raises the event of a
// failure inside the OP. The event names no client: nothing proved which one
// is behind the request. The log line of a failed key fetch names the client
// whose keys were asked for.
func failAuthn(ctx context.Context, w http.ResponseWriter, opts AuthenticateOpts, clientID string, err error, usedBasic bool) {
	if stage := WriteAuthnError(w, err, usedBasic); stage != "" {
		ReportServerError(ctx, opts.Audit, ServerFault{Endpoint: opts.Endpoint, Stage: stage, Err: err})
		return
	}
	LogKeyFetchFailure(ctx, opts.Audit, ServerFault{
		Endpoint: opts.Endpoint, Stage: auditevent.StageClientKeysFetch, ClientID: clientID, Err: err,
	})
}

// emitPreviousSecretUsed records that a client authenticated with its
// previous secret, so operators can see which clients still have to
// switch before the window closes. The secret itself is never attached.
func emitPreviousSecretUsed(ctx context.Context, emitter audit.Emitter, clientID string, method clientauth.Method) {
	emitter = audit.OrDiscard(emitter)
	emitter.Emit(ctx, audit.Event{
		Name:     string(auditevent.AuditClientAuthnPreviousSecret),
		Level:    audit.LevelWarn,
		Message:  "client authenticated with its previous secret",
		ClientID: clientID,
		Extras:   map[string]any{"method": string(method)},
	})
}

// resolveAndVerifyClient looks the presented client_id up and verifies
// the credentials against it, returning the registered client on
// success and a clientauth sentinel on every rejection.
//
// Both outcomes cost the caller the same wall-clock. A lookup that
// cannot name a client is handed to [clientauth.VerifyClient] as a nil
// client, which is the input its nil-client branch exists to absorb: it
// burns the work factor the secret or assertion check would have, so an
// unregistered client_id is indistinguishable from a wrong secret.
// Returning straight from the failed lookup left that branch
// unreachable from a served request and turned the difference into a
// signal anyone can read with a stopwatch, no credential required.
//
// Only the "not resolvable" class pays it. A genuine store failure
// answers with a different status entirely, so there is nothing to
// hide, and padding it would hand a broken backend a memory-cost
// amplifier on every request arriving during the outage.
//
// A request with no body credential from a client registered for an
// RFC 8705 §2 method is relabelled with that method once the client is
// known, so the failure audit and the returned credentials name it.
func resolveAndVerifyClient(
	ctx context.Context,
	r *http.Request,
	creds *clientauth.Credentials,
	opts AuthenticateOpts,
) (*store.Client, clientauth.Verified, error) {
	verifier := opts.SecretVerifier
	if verifier == nil {
		verifier = &clientauth.Argon2id{}
	}
	verifyOpts := clientauth.VerifyOpts{
		SecretVerifier:      verifier,
		AssertionVerifier:   opts.AssertionVerifier,
		CertificateVerifier: opts.CertificateVerifier,
		Request:             r,
		AllowedMethods:      opts.AllowedMethods,
		Now:                 opts.Now,
	}

	client, err := LookupClient(ctx, opts.Clients, creds.ClientID)
	if err != nil {
		if errors.Is(err, clientauth.ErrCredentialsInvalid) {
			_, err = clientauth.VerifyClient(ctx, creds, nil, verifyOpts)
		}
		return nil, clientauth.Verified{}, err
	}
	creds.Method = clientauth.EffectiveMethod(creds, client)
	verified, err := clientauth.VerifyClient(ctx, creds, client, verifyOpts)
	if err != nil {
		return nil, clientauth.Verified{}, err
	}
	return client, verified, nil
}

func usedBasicAuth(r *http.Request) bool {
	if r == nil {
		return false
	}
	scheme, _, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	return ok && strings.EqualFold(scheme, "Basic")
}

// errPrivateKeyJWTDisabled is the sentinel surfaced via the audit hook
// when a request presents a private_key_jwt assertion at an endpoint
// whose [AuthenticateOpts.AssertionVerifier] is nil. The wire response
// stays at the canonical invalid_client envelope; the audit reason
// string lets SOC tooling distinguish "disabled" from "malformed".
var errPrivateKeyJWTDisabled = errors.New("private_key_jwt is not enabled")

// IsPrivateKeyJWTDisabled reports whether err is the sentinel
// [AuthenticateClient] passes to onFailure when private_key_jwt is not
// configured. Callers that translate the failure into an audit reason
// code use this rather than comparing the error string directly.
func IsPrivateKeyJWTDisabled(err error) bool {
	return errors.Is(err, errPrivateKeyJWTDisabled)
}

// LookupClient resolves the registered client for id, mapping
// [store.ErrNotFound] to [clientauth.ErrCredentialsInvalid] so the
// caller cannot tell "unknown client" apart from "wrong secret"
// through the error surface.
//
// An empty id collapses onto ErrCredentialsInvalid for the same reason:
// a probe that omits the id should look identical to a probe that
// supplies a wrong one.
func LookupClient(ctx context.Context, clients store.ClientStore, id string) (*store.Client, error) {
	if id == "" || clients == nil {
		return nil, clientauth.ErrCredentialsInvalid
	}
	c, err := clients.GetClient(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, clientauth.ErrCredentialsInvalid
		}
		return nil, err
	}
	if c == nil {
		// A nil client alongside a nil error violates the store contract.
		// A backend that cannot produce the record has not proven the
		// presented credentials belong to a registered client, so the
		// lookup collapses onto the same rejection an unknown id gets.
		return nil, clientauth.ErrCredentialsInvalid
	}
	return c, nil
}

// ReasonForAuthnError maps a clientauth sentinel onto the short reason
// code endpoints emit on audit events. The codes match the clientauth
// error names so a reader can grep from an audit line back to the
// failing branch in the verifier. The catalogue is closed; an unknown
// error collapses onto "server_error".
func ReasonForAuthnError(err error) string {
	switch {
	case errors.Is(err, clientauth.ErrNoCredentials):
		return "no_credentials"
	case errors.Is(err, clientauth.ErrAmbiguousCredentials):
		return "ambiguous_credentials"
	case errors.Is(err, clientauth.ErrUnsupportedMethod):
		return "unsupported_method"
	case errors.Is(err, clientauth.ErrClientMismatch):
		return "client_mismatch"
	case errors.Is(err, mtls.ErrNoClientCert):
		return "client_certificate_missing"
	case errors.Is(err, mtls.ErrCertMalformed):
		return "client_certificate_malformed"
	case errors.Is(err, mtls.ErrCertChainUnverified), errors.Is(err, mtls.ErrCertUntrusted):
		return "client_certificate_untrusted"
	case isCertificateMismatch(err):
		return "client_certificate_mismatch"
	case errors.Is(err, clientauth.ErrCredentialsInvalid):
		return "invalid_client_credentials"
	case errors.Is(err, clientauth.ErrAssertionMalformed):
		return "assertion_malformed"
	case errors.Is(err, clientauth.ErrAssertionReplayed):
		return "assertion_replayed"
	case IsPrivateKeyJWTDisabled(err):
		return "private_key_jwt_disabled"
	default:
		return "server_error"
	}
}

// isCertificateMismatch reports whether err is an RFC 8705 §2 rejection of
// a presented certificate against the client's registered matcher or keys.
func isCertificateMismatch(err error) bool {
	for _, target := range []error{
		mtls.ErrSubjectMismatch, mtls.ErrSANMismatch, mtls.ErrNoMatchingJWK, mtls.ErrJWKSMalformed,
		mtls.ErrNoMatcherConfigured, mtls.ErrAmbiguousMatcher, mtls.ErrMatcherMalformed,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// EmitAuthnFailure raises an audit event for a pre-authentication
// failure. The helper is the consolidated form of the per-endpoint
// emit functions: callers pass their event name, the resolved
// client_id (when known), and the underlying error. A nil sink
// collapses onto [audit.Discard] so handlers can call the helper
// unconditionally without a nil-check.
//
// The wire response stays at the RFC 6749 §5.2 canonical shape; the
// audit event surfaces the attempted client_id and a short reason
// code for SOC tooling. A lookup cut short because the caller left judged no
// credential and raises nothing.
func EmitAuthnFailure(
	ctx context.Context,
	emitter audit.Emitter,
	eventName, message, clientID string,
	err error,
	method ...string,
) {
	if CallerLeft(ctx, err) {
		return
	}
	emitter = audit.OrDiscard(emitter)
	extras := map[string]any{"reason": ReasonForAuthnError(err)}
	if len(method) > 0 && method[0] != "" {
		extras["method"] = method[0]
	}
	emitter.Emit(ctx, audit.Event{
		Name:     eventName,
		Level:    audit.LevelWarn,
		Message:  message,
		ClientID: clientID,
		Extras:   extras,
	})
}

// EventClientAuthnFailure is the canonical audit-event name for a
// pre-issuance client authentication failure (RFC 6749 §5.2). Endpoints
// that report such failures under one shared name use it so the audit
// stream stays uniform; the value comes from the registry exposed publicly
// as op/audit.ClientAuthnFailure.
const EventClientAuthnFailure = string(auditevent.AuditClientAuthnFailure)

// AuditAuthnFailure returns the onFailure hook for [AuthenticateClient]
// that raises eventName with message through [EmitAuthnFailure], carrying
// the attempted client_id and authentication method when the credentials
// parsed far enough to name them.
func AuditAuthnFailure(ctx context.Context, emitter audit.Emitter, eventName, message string) func(*clientauth.Credentials, error) {
	return func(creds *clientauth.Credentials, err error) {
		clientID, method := "", ""
		if creds != nil {
			clientID = creds.ClientID
			method = string(creds.Method)
		}
		EmitAuthnFailure(ctx, emitter, eventName, message, clientID, err, method)
	}
}

// AuthenticateClientAudited authenticates the client behind r like
// [AuthenticateClient], raising [EventClientAuthnFailure] with failureMessage
// through opts.Audit when authentication fails. The response is written on
// failure; the bool reports success.
func AuthenticateClientAudited(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	opts AuthenticateOpts,
	failureMessage string,
) (*store.Client, *clientauth.Credentials, bool) {
	return AuthenticateClient(ctx, w, r, opts,
		AuditAuthnFailure(ctx, opts.Audit, EventClientAuthnFailure, failureMessage))
}

// RequireConfidentialClient refuses an authenticated public client, which
// proved nothing beyond knowing a client_id. It hands the rejection to
// onFailure as [clientauth.ErrCredentialsInvalid], writes invalid_client
// with description and returns false.
func RequireConfidentialClient(
	w http.ResponseWriter,
	client *store.Client,
	creds *clientauth.Credentials,
	description string,
	onFailure func(creds *clientauth.Credentials, err error),
) bool {
	if client != nil && !clientauth.IsPublicClient(client) {
		return true
	}
	if onFailure != nil {
		onFailure(creds, clientauth.ErrCredentialsInvalid)
	}
	WriteInvalidClient(w, creds != nil && creds.Method == clientauth.MethodSecretBasic, description)
	return false
}
