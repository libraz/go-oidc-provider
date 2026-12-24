package tokenendpoint

import (
	"context"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/op/store"
)

// chainPublicSubject is [revocation.ChainPublicSubject] for client's record.
func chainPublicSubject(ctx context.Context, deps Deps, client *store.Client, rec *store.RefreshToken) (sub string, kept bool, err error) {
	return revocation.ChainPublicSubject(rec, func() (string, error) {
		return projectPublicSubject(ctx, deps, rec.Subject, client)
	})
}

// requireIssuedSubject refuses a refresh whose tokens would carry another
// "sub" than the chain was issued with (OIDC Core 1.0 §12.2): the client's
// metadata changed underneath the chain. It is not a replay, so nothing is
// revoked. Returns true when the request may proceed.
func requireIssuedSubject(ctx context.Context, w http.ResponseWriter, deps Deps, client *store.Client, rec *store.RefreshToken) bool {
	if rec.IssuedSubject == "" {
		return true
	}
	_, kept, err := chainPublicSubject(ctx, deps, client, rec)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageSubjectProject, err)
		return false
	}
	if kept {
		return true
	}
	deps.audit().Emit(ctx, audit.Event{
		Name:     string(auditevent.AuditRefreshSubjectChanged),
		Level:    audit.LevelWarn,
		Message:  "refresh refused: the client's metadata now yields another sub than the chain was issued with",
		ClientID: client.ID,
		Extras:   map[string]any{"grant_id": rec.GrantID},
	})
	endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "refresh token rejected")
	return false
}
