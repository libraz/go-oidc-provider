package endpointsupport

import (
	"context"
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/op/store"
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
	// the operational log, never the client or the audit stream.
	Err error
	// Description is the fixed error_description on the wire; usually empty.
	Description string
}

// FailServerError reports fault and answers it with a 500 server_error.
func FailServerError(ctx context.Context, w http.ResponseWriter, emitter audit.Emitter, fault ServerFault) {
	ReportServerError(ctx, emitter, fault)
	WriteOAuthError(w, http.StatusInternalServerError, ErrServerError, fault.Description)
}

// FailPlain is [FailServerError] for the endpoints that answer a failure
// with a plain-text 500 instead of an OAuth error body.
func FailPlain(ctx context.Context, w http.ResponseWriter, emitter audit.Emitter, fault ServerFault) {
	ReportServerError(ctx, emitter, fault)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

// CallerLeft reports whether err is only the end of a request its caller gave
// up on. A request that ran out of time is a failure, whatever its store calls
// that. An event that says a read failed is not raised for it. One that says
// a session or credential outlived the request still is.
func CallerLeft(ctx context.Context, err error) bool {
	return errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled)
}

// ReportServerError raises [auditevent.AuditEndpointServerError] for fault.
// A request its caller gave up on raises nothing: the store or signer was
// told to stop and did not fail.
func ReportServerError(ctx context.Context, emitter audit.Emitter, fault ServerFault) {
	if CallerLeft(ctx, fault.Err) {
		return
	}
	extras := auditevent.FailureExtras(fault.Stage, !fault.Spent)
	extras["endpoint"] = string(fault.Endpoint)
	audit.EmitDetached(ctx, emitter, audit.Event{
		Name:     string(auditevent.AuditEndpointServerError),
		Level:    audit.LevelError,
		Message:  "a request failed for a reason inside the OP",
		ClientID: fault.ClientID,
		Extras:   extras,
		Cause:    fault.Err,
	})
}

// LogFault writes the cause of fault to the operational log in the shape of
// the line behind [ReportServerError], for a request whose answer shows no
// server error: one that is refused, or that goes on without what failed. It
// raises no event. message says what failed.
func LogFault(ctx context.Context, emitter audit.Emitter, message string, fault ServerFault) {
	logCause(ctx, emitter, audit.LevelError, message, fault)
}

// LogFetchFailure is [LogFault] for a request refused because a document of a
// client or an issuer could not be fetched. The outage of a host the OP does
// not run is a warning; a failure on the OP's side of the fetch is an error.
func LogFetchFailure(ctx context.Context, emitter audit.Emitter, message string, fault ServerFault) {
	level := audit.LevelWarn
	if remotecache.IsLocalFault(fault.Err) {
		level = audit.LevelError
	}
	logCause(ctx, emitter, level, message, fault)
}

func logCause(ctx context.Context, emitter audit.Emitter, level audit.Level, message string, fault ServerFault) {
	if CallerLeft(ctx, fault.Err) {
		return
	}
	audit.LogOnly(ctx, emitter, audit.Event{
		Level:    level,
		Message:  message,
		ClientID: fault.ClientID,
		Extras:   map[string]any{"endpoint": string(fault.Endpoint), "failure_stage": string(fault.Stage)},
		Cause:    fault.Err,
	})
}

// LogKeyFetchFailure is [LogFetchFailure] for signing keys. It ignores every
// error that is not a failed fetch, so a caller passes each refusal through it.
func LogKeyFetchFailure(ctx context.Context, emitter audit.Emitter, fault ServerFault) {
	if rpjwks.IsFetchFailure(fault.Err) {
		LogFetchFailure(ctx, emitter, "a request was refused because signing keys could not be fetched", fault)
	}
}

// HeldFault keeps the first failure a request met until its outcome is
// known, for the endpoints whose answer cannot show one. The zero value is
// ready to use; a nil one drops what it is given.
type HeldFault struct{ fault *ServerFault }

// Hold keeps fault unless an earlier one is held or it is a missing record.
func (h *HeldFault) Hold(fault ServerFault) {
	if h != nil && h.fault == nil && !errors.Is(fault.Err, store.ErrNotFound) {
		h.fault = &fault
	}
}

// Release forgets the failure: the request reached its outcome without it.
func (h *HeldFault) Release() {
	if h != nil {
		h.fault = nil
	}
}

// Report raises the event of the held failure, if any.
func (h *HeldFault) Report(ctx context.Context, emitter audit.Emitter) {
	if h != nil && h.fault != nil {
		ReportServerError(ctx, emitter, *h.fault)
	}
}
