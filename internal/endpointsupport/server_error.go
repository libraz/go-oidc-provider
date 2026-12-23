package endpointsupport

import (
	"context"
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
)

// ServerFault describes a request that failed for a reason inside the OP.
type ServerFault struct {
	// Endpoint is the endpoint that failed.
	Endpoint auditevent.Endpoint
	// Stage is the step that failed.
	Stage auditevent.FailureStage
	// ClientID is the client behind the request, when known.
	ClientID string
	// Spent reports that a one-time credential of the request may already
	// be used up, so the client cannot present it again.
	Spent bool
	// Err is the cause. It decides whether the caller gave up and reaches
	// neither the client nor the audit stream.
	Err error
	// Description is the fixed error_description on the wire; usually empty.
	Description string
}

// FailServerError reports fault and answers it with a 500 server_error.
func FailServerError(ctx context.Context, w http.ResponseWriter, emitter audit.Emitter, fault ServerFault) {
	ReportServerError(ctx, emitter, fault)
	WriteReportedServerError(w, fault.Description)
}

// FailPlain is [FailServerError] for the endpoints that answer a failure
// with a plain-text 500 instead of an OAuth error body.
func FailPlain(ctx context.Context, w http.ResponseWriter, emitter audit.Emitter, fault ServerFault) {
	ReportServerError(ctx, emitter, fault)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

// ReportServerError raises [auditevent.AuditEndpointServerError] for fault.
// A request its caller gave up on raises nothing: the store or signer was
// told to stop and did not fail.
func ReportServerError(ctx context.Context, emitter audit.Emitter, fault ServerFault) {
	if errors.Is(fault.Err, context.Canceled) && ctx.Err() != nil {
		return
	}
	audit.OrDiscard(emitter).Emit(context.WithoutCancel(ctx), audit.Event{
		Name:     string(auditevent.AuditEndpointServerError),
		Level:    audit.LevelError,
		Message:  "a request failed for a reason inside the OP",
		ClientID: fault.ClientID,
		Extras: map[string]any{
			"endpoint":      string(fault.Endpoint),
			"failure_stage": string(fault.Stage),
			"retryable":     !fault.Spent,
		},
	})
}

// WriteReportedServerError answers 500 server_error for a failure the caller
// has already raised its own audit event for. Every other site goes through
// [FailServerError].
func WriteReportedServerError(w http.ResponseWriter, description string) {
	WriteOAuthError(w, http.StatusInternalServerError, ErrServerError, description)
}
