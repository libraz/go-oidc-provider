package endpointsupport

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
)

// ReportRedirectRefused raises [auditevent.AuditRedirectURIMismatch] for a
// target the OP does not redirect to. registered tells a value of the stored
// client, which the operator has to repair, from one the client never listed.
func ReportRedirectRefused(
	ctx context.Context, emitter audit.Emitter, endpoint auditevent.Endpoint, clientID, uri string, registered bool,
) {
	message := "redirect URI is not registered for this client"
	if registered {
		message = "registered redirect URI is not one the OP redirects to"
	}
	audit.OrDiscard(emitter).Emit(ctx, audit.Event{
		Name:     string(auditevent.AuditRedirectURIMismatch),
		Level:    audit.LevelWarn,
		Message:  message,
		ClientID: clientID,
		Extras: map[string]any{
			"endpoint":     string(endpoint),
			"redirect_uri": uri,
			"registered":   registered,
		},
	})
}
