// Package grantmgmtendpoint implements the OAuth 2.0 Grant Management
// draft's grant management endpoint: a confidential-client API for
// querying (GET) and revoking (DELETE) a previously established grant by
// its grant_id. Grant creation / replace / merge happen at the
// authorization endpoint; this endpoint owns the read and delete halves.
//
// Every request is authenticated as a confidential client: a client
// registered with token_endpoint_auth_method=none is refused with
// invalid_client even where the OP otherwise admits it, because its
// authentication proves nothing and the grant_id in the request path
// would become the sole credential. The target grant MUST belong to the
// authenticated client — a grant_id owned by a different client is
// reported as 404 (not 403) so the endpoint does not confirm the
// existence of another client's grant.
//
// A grant_id addresses exactly one grant. DELETE therefore revokes the
// addressed grant and the tokens issued under it, and nothing else: a
// (subject, client) pair may legitimately hold several independent
// grants, because grant_management_action=create mints a fresh grant_id
// on every use. Widening the delete to every grant of the same
// (subject, client) would let one client's revoke silently destroy
// grants the client still manages, behind a 204 that reads as though a
// single grant was removed.
package grantmgmtendpoint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Clock is the package-local name for the shared wall-clock interface; a nil
// Clock falls back to the system clock.
type Clock = timex.Clock

// Deps is the grant management endpoint's dependency set.
type Deps struct {
	// Clients is the read-only client registry for authentication.
	Clients store.ClientStore

	// Grants is the consent substore the endpoint reads (query) and
	// deletes (revoke).
	Grants store.GrantStore

	// RefreshTokens / OpaqueAccessTokens / AccessTokens / GrantRevocations
	// back the revoke cascade, mirroring the token endpoint's grant
	// teardown. Nil substores are skipped.
	RefreshTokens      store.RefreshTokenStore
	OpaqueAccessTokens store.OpaqueAccessTokenStore
	AccessTokens       store.AccessTokenRegistry
	GrantRevocations   store.GrantRevocationStore

	// RevocationStrategy selects how JWT access tokens are torn down
	// (tombstone vs per-JTI registry), matching the token endpoint.
	RevocationStrategy store.AccessTokenRevocationStrategy

	// AccessTokenTTL bounds the grant tombstone's retention window
	// (now + TTL + grace) so a verifier rejects every access token
	// issued before the revoke until the tombstone is collected.
	AccessTokenTTL time.Duration

	// Audit receives grant-management events. Nil collapses to a
	// no-op emitter so tests / embedders that do not opt in keep the
	// endpoint behaviour unchanged.
	Audit audit.Emitter

	// Client-authentication wiring, identical to the sibling endpoints.
	SecretVerifier           clientauth.SecretVerifier
	AssertionVerifier        clientauth.AssertionVerifier
	CertificateVerifier      clientauth.CertificateVerifier
	AllowedClientAuthMethods []clientauth.Method

	// QueryEnabled / RevokeEnabled gate the GET (query) and DELETE
	// (revoke) operations on the configured grant_management_actions set
	// (WithGrantManagement). An operation absent from the advertised set
	// is rejected with 405 so the endpoint never honours an action the OP
	// did not declare in grant_management_actions_supported.
	QueryEnabled  bool
	RevokeEnabled bool

	// Clock supplies the wall-clock reading; nil falls back to the
	// system clock.
	Clock Clock
}

const (
	auditGrantManagementRevoked      = string(auditevent.AuditGrantManagementRevoked)
	auditGrantManagementRevokeFailed = string(auditevent.AuditGrantManagementRevokeFailed)
	failureStageGrantRevoke          = "grant_cascade"
)

func (d *Deps) now() time.Time {
	return timex.OrSystem(d.Clock).Now()
}

func (d *Deps) audit() audit.Emitter {
	return audit.OrDiscard(d.Audit)
}

// queryResponse is the Grant Management draft query body. scopes is an
// array of scope objects (one entry carrying the space-delimited grant
// scope); authorization_details echoes the RFC 9396 grant details.
type queryResponse struct {
	Scopes               []scopeEntry     `json:"scopes,omitempty"`
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`
}

type scopeEntry struct {
	Scope string `json:"scope"`
}

// Handler returns the http.Handler for the grant management endpoint. It
// expects to be mounted at a pattern carrying a "{grant_id}" path value
// (for example "/oidc/grant_management/{grant_id}").
func Handler(deps Deps) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if !deps.QueryEnabled {
				rejectMethod(w, deps)
				return
			}
			serveQuery(w, r, deps)
		case http.MethodDelete:
			if !deps.RevokeEnabled {
				rejectMethod(w, deps)
				return
			}
			serveRevoke(w, r, deps)
		default:
			rejectMethod(w, deps)
		}
	})
}

// rejectMethod answers a request whose method maps to a grant_management
// action the OP did not advertise. The Allow header reflects only the
// enabled operations so a client can discover the supported set.
func rejectMethod(w http.ResponseWriter, deps Deps) {
	httpx.MethodNotAllowed(w, allowHeader(deps))
}

func allowHeader(deps Deps) string {
	methods := make([]string, 0, 2)
	if deps.QueryEnabled {
		methods = append(methods, http.MethodGet)
	}
	if deps.RevokeEnabled {
		methods = append(methods, http.MethodDelete)
	}
	return strings.Join(methods, ", ")
}

// resolveOwnedGrant authenticates the client and resolves the grant named
// by the {grant_id} path value, enforcing client ownership. It writes the
// response and returns ok=false on any failure (auth failure already
// surfaced by the auth helper; a missing / foreign grant becomes 404).
func resolveOwnedGrant(w http.ResponseWriter, r *http.Request, deps Deps) (*store.Client, *store.Grant, bool) {
	// Reject a malformed query up front so the authenticator never sees
	// a half-parsed request: on a bodyless method the query string is
	// where private_key_jwt clients put their client_assertion (Basic /
	// mTLS auth flow through the request headers regardless). The body
	// is size-capped first (a GET / DELETE rarely carries one, but the
	// cap is cheap defence against memory exhaustion).
	endpointsupport.LimitFormBody(w, r)
	if err := r.ParseForm(); err != nil {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, endpointsupport.ErrInvalidRequest, "malformed request")
		return nil, nil, false
	}
	auditFailure := endpointsupport.AuditAuthnFailure(r.Context(), deps.audit(),
		endpointsupport.EventClientAuthnFailure, "grant management client authentication failed")
	client, creds, ok := endpointsupport.AuthenticateClient(r.Context(), w, r,
		endpointsupport.AuthenticateOpts{
			Clients:             deps.Clients,
			SecretVerifier:      deps.SecretVerifier,
			AssertionVerifier:   deps.AssertionVerifier,
			CertificateVerifier: deps.CertificateVerifier,
			AllowedMethods:      deps.AllowedClientAuthMethods,
			Now:                 deps.now(),
			Audit:               deps.audit(),
			Endpoint:            auditevent.EndpointGrantManagement,
		}, auditFailure)
	if !ok {
		return nil, nil, false
	}
	// A public client would leave the grant_id in the request path as the
	// only credential, and a path segment reaches proxy logs and history.
	if !endpointsupport.RequireConfidentialClient(w, client, creds,
		"grant management requires a confidential client", auditFailure) {
		return nil, nil, false
	}
	grantID := strings.TrimSpace(r.PathValue("grant_id"))
	if grantID == "" {
		endpointsupport.WriteOAuthError(w, http.StatusNotFound, endpointsupport.ErrInvalidRequest, "grant_id is required")
		return nil, nil, false
	}
	g, err := findGrant(r.Context(), deps.Grants, grantID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// The store could not answer whether the grant exists. Reporting
		// 404 here would tell a client trying to contain a compromise that
		// the grant is already gone, and DELETE's idempotency makes that a
		// reason not to retry — the grant and its token chain would survive
		// the incident. Surface the fault so the caller retries.
		endpointsupport.FailServerError(r.Context(), w, deps.audit(), endpointsupport.ServerFault{
			Endpoint: auditevent.EndpointGrantManagement, Stage: auditevent.StageGrantLookup,
			ClientID: client.ID, Err: err, Description: "could not resolve grant",
		})
		return nil, nil, false
	}
	if err != nil || g == nil || g.ClientID != client.ID {
		// Proven absence, and ownership failure, are both reported as 404 so
		// the endpoint does not confirm that another client's grant exists.
		endpointsupport.WriteOAuthError(w, http.StatusNotFound, endpointsupport.ErrInvalidRequest, "grant not found")
		return nil, nil, false
	}
	return client, g, true
}

// findGrant looks grantID up, which comes from the request path. One no store
// can hold names no grant.
func findGrant(ctx context.Context, grants store.GrantStore, grantID string) (*store.Grant, error) {
	if !identifier.Storable(grantID) {
		return nil, store.ErrNotFound
	}
	return grants.Find(ctx, grantID)
}

func serveQuery(w http.ResponseWriter, r *http.Request, deps Deps) {
	_, g, ok := resolveOwnedGrant(w, r, deps)
	if !ok {
		return
	}
	body := queryResponse{AuthorizationDetails: authorizationdetails.Canonical(g.AuthorizationDetails)}
	if scope := oidcscope.Grantable(g.Scope); len(scope) > 0 {
		body.Scopes = []scopeEntry{{Scope: oidcscope.Join(scope)}}
	}
	httpx.StampNoStore(w)
	_ = httpx.WriteJSON(w, http.StatusOK, body)
}

func serveRevoke(w http.ResponseWriter, r *http.Request, deps Deps) {
	client, g, ok := resolveOwnedGrant(w, r, deps)
	if !ok {
		return
	}
	if err := revokeGrantCascade(r.Context(), deps, g.ID); err != nil {
		// The cascade deletes the grant record last, so a failure leaves it
		// live and queryable. Reporting 204 would be a false success; surface
		// a server_error and let the client retry the cascade.
		deps.audit().Emit(r.Context(), audit.Event{
			Name:     auditGrantManagementRevokeFailed,
			Level:    audit.LevelError,
			Message:  "grant management grant revoke failed",
			ActorID:  g.Subject,
			ClientID: client.ID,
			Extras: map[string]any{
				"failure_stage": failureStageGrantRevoke,
				"retryable":     true,
			},
		})
		endpointsupport.FailServerError(r.Context(), w, deps.audit(), endpointsupport.ServerFault{
			Endpoint: auditevent.EndpointGrantManagement, Stage: auditevent.StageGrantRevoke,
			ClientID: client.ID, Err: err, Description: "could not revoke grant",
		})
		return
	}
	deps.audit().Emit(r.Context(), audit.Event{
		Name:     auditGrantManagementRevoked,
		Level:    audit.LevelInfo,
		Message:  "grant management grant revoked",
		ActorID:  g.Subject,
		ClientID: client.ID,
		Extras: map[string]any{
			"grant_id": g.ID,
		},
	})
	httpx.StampNoStore(w)
	w.WriteHeader(http.StatusNoContent)
}

// revokeGrantCascade tears one grant down through [revocation.Revoker] —
// the same JWT / opaque / refresh rungs and tombstone-retention formula
// /revoke and /end_session use — then deletes the grant record so a
// subsequent query reports it gone. Every rung is attempted independently
// (a JWT-cascade fault does not skip the opaque or refresh rungs); the
// grant record is deleted only when every rung completed, so a partial
// teardown leaves the grant live and queryable for the caller to retry.
//
// Every store call is keyed by grantID, so the request's blast radius is
// the grant the caller addressed. serveRevoke never enumerates the
// subject's other grants: the endpoint has no way to tell a stale
// duplicate from a grant the client created deliberately, and only the
// addressed grant_id was authenticated against the client.
func revokeGrantCascade(ctx context.Context, deps Deps, grantID string) error {
	err := revocation.NewRevoker(
		deps.RefreshTokens, deps.OpaqueAccessTokens, deps.AccessTokens, deps.GrantRevocations,
		deps.RevocationStrategy, deps.AccessTokenTTL, deps.now(), "grant_management_revoke",
	).RevokeGrant(ctx, deps.Grants, grantID)
	if err != nil {
		// DELETE is an idempotent security operation: RevokeGrant already
		// reads a concurrently removed record as the desired absent state.
		return fmt.Errorf("grant management: revoke grant %s: %w", grantID, err)
	}
	return nil
}
