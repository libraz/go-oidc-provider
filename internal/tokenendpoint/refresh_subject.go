package tokenendpoint

import (
	"context"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/op/store"
)

// chainPublicSubject returns the "sub" a refresh of the chain yields under
// client's current record. A chain that stores a public subject keeps it.
func chainPublicSubject(ctx context.Context, deps Deps, client *store.Client, subject string, public bool) (string, error) {
	if public {
		return subject, nil
	}
	return projectPublicSubject(ctx, deps, subject, client)
}

// requireIssuedSubject refuses a refresh whose tokens would carry another
// "sub" than the chain was issued with (OIDC Core 1.0 §12.2): the client's
// metadata changed underneath the chain. It is not a replay, so nothing is
// revoked. Returns true when the request may proceed.
func requireIssuedSubject(ctx context.Context, w http.ResponseWriter, deps Deps, client *store.Client, rec *store.RefreshToken) bool {
	if rec.IssuedSubject == "" {
		return true
	}
	current, err := chainPublicSubject(ctx, deps, client, rec.Subject, rec.SubjectPublic)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageSubjectProject, err)
		return false
	}
	if current == rec.IssuedSubject {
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
