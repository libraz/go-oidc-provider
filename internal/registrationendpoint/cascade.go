package registrationendpoint

import (
	"context"
	"errors"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/op/store"
)

// cleanupTimeout bounds each step that runs under [detachCleanup].
const cleanupTimeout = 30 * time.Second

// detachCleanup returns a context for work that has to finish once the
// registry has changed: a rollback, or the revocations a deletion owes. It
// ignores the request's cancellation, because the client that hangs up
// would otherwise leave the change half done with nothing to resume it.
func detachCleanup(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// cascadeRevokeByClient runs the in-tree client-deletion cascade
// against every substore that implements [store.RevokeByClient]. The
// helper isolates the type-assertion ladder so the rest of the
// delete handler remains linear.
//
// The probed substores cover refresh tokens, grants, the JWT
// access-token registry, and the opaque access-token store.
// A backend that does not implement [store.RevokeByClient] is
// skipped, and the embedder's [Deps.OnClientDeleted] hook is
// responsible for its records. The operator learns of it at startup:
// op.New logs every such substore as a missing optional capability
// when dynamic registration is on.
//
// Failures are reported but do not abort the cascade or the response:
// the client record is already gone and re-creating it under the
// same id would clash with the RFC 7591 §3 contract.
//
// A JWT access-token registry that implements [store.RevokeByClient]
// marks its rows revoked here rather than deleting them, matching the
// interface's mark-revoked contract. A backend that does not
// implement it is still covered: the endpoints that verify a JWT AT
// — userinfo, introspection, token exchange — require the token's
// client to still be registered and treat a deleted client as
// revoked, so client deletion alone closes that token class even
// without this cascade step; see the client probe in
// internal/endpointsupport.
func cascadeRevokeByClient(ctx context.Context, deps Deps, clientID string) {
	probeRevokeByClient(ctx, deps, clientID, deps.RefreshTokens, auditevent.AuditDCRCascadeRefreshRevokeFailed, auditevent.StageTokenRevoke)
	probeRevokeByClient(ctx, deps, clientID, deps.Grants, auditevent.AuditDCRCascadeGrantRevokeFailed, auditevent.StageGrantRevoke)
	probeRevokeByClient(ctx, deps, clientID, deps.AccessTokens, auditevent.AuditDCRCascadeAccessTokenRevokeFailed, auditevent.StageTokenRevoke)
	probeRevokeByClient(ctx, deps, clientID, deps.OpaqueAccessTokens, auditevent.AuditDCRCascadeOpaqueAccessTokenRevokeFailed, auditevent.StageTokenRevoke)
}

// probeRevokeByClient runs the [store.RevokeByClient] type-assertion
// for one substore. The helper exists so [cascadeRevokeByClient]
// stays under the cognitive-complexity gate as more substores are
// added to the cascade; it is not exported.
//
// substore is the typed substore handle (a [store.RefreshTokenStore],
// [store.GrantStore], etc). A nil substore short-circuits — the
// caller's [Deps] field is allowed to be unset.
func probeRevokeByClient(ctx context.Context, deps Deps, clientID string, substore any, eventName auditevent.Name, stage auditevent.FailureStage) {
	if substore == nil {
		return
	}
	rb, ok := substore.(store.RevokeByClient)
	if !ok {
		return
	}
	if err := rb.RevokeByClient(ctx, clientID); err != nil {
		deps.audit().Emit(ctx, audit.Event{
			Name:     string(eventName),
			Level:    audit.LevelError,
			Message:  "dynamic client deletion credential cascade failed",
			ClientID: clientID,
			Extras:   auditevent.FailureExtras(stage, false),
			Cause:    err,
		})
	}
}

// deleteSSFStream removes the stream clientID owns and, per
// [store.SSFStreamStore.Delete], every event queued for it. A client without
// a stream is done.
//
// [handleDelete] runs it before the client row goes, because the push worker
// looks at the stream and never at the client: a stream left behind would
// keep receiving, and a client registered again under the same id would
// inherit it. It runs once more after the row is gone, for a stream the
// receiver created in between; retryable is false then, because the client
// can no longer ask again. That run also reports a store that answered with the
// stream of another client, behind which the client's own may still exist.
func deleteSSFStream(ctx context.Context, deps Deps, clientID string, retryable bool) error {
	if deps.SSFStreams == nil {
		return nil
	}
	stream, err := lookup.Exact(ctx, clientID, deps.SSFStreams.GetByClient,
		func(s *store.SSFStream) string { return s.ClientID })
	if err == nil {
		err = deps.SSFStreams.Delete(ctx, stream.ID)
	}
	if errors.Is(err, store.ErrNotFound) && (retryable || !errors.Is(err, lookup.ErrOtherRecord)) {
		return nil
	}
	if err != nil {
		deps.audit().Emit(ctx, audit.Event{
			Name:     string(auditevent.AuditDCRCascadeSSFStreamDeleteFailed),
			Level:    audit.LevelError,
			Message:  "dynamic client deletion could not remove the shared signals stream",
			ClientID: clientID,
			Extras:   auditevent.FailureExtras(auditevent.StageSSFStreamDelete, retryable),
			Cause:    err,
		})
		return audit.Logged(err, audit.LevelError)
	}
	deps.audit().Emit(context.WithoutCancel(ctx), audit.Event{
		Name:     string(auditevent.AuditSSFStreamDeleted),
		Level:    audit.LevelInfo,
		Message:  "shared signals stream deleted with its client",
		ActorID:  clientID,
		ClientID: clientID,
		Extras:   map[string]any{"stream_id": stream.ID, "delivery": string(stream.Delivery.Method)},
	})
	return nil
}
