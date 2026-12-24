package tokenendpoint

import (
	"context"
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/op/store"
)

// faultSink follows one token request. It knows the client once the request
// is authenticated and whether the presented credential may be used up, and
// can hold back the event of a failure until the work around it has settled.
// A nil sink reports at once and names no client.
type faultSink struct {
	clientID string
	spent    bool
	holding  bool
	held     *endpointsupport.ServerFault
}

// hold keeps later failures back and forgets what an abandoned attempt left.
func (s *faultSink) hold() {
	if s != nil {
		s.holding, s.held, s.spent = true, nil, false
	}
}

// spend records that the presented credential may be used up from here on.
func (s *faultSink) spend() {
	if s != nil {
		s.spent = true
	}
}

// keep records that the presented credential was left unused after all.
func (s *faultSink) keep() {
	if s != nil {
		s.spent = false
	}
}

// client names the authenticated client, or nothing before identify.
func (s *faultSink) client() string {
	if s == nil {
		return ""
	}
	return s.clientID
}

// take ends the hold and returns the failure held back, if any.
func (s *faultSink) take() *endpointsupport.ServerFault {
	if s == nil {
		return nil
	}
	held := s.held
	s.holding, s.held = false, nil
	return held
}

// takeConflict drops a held failure that only says another transaction got
// ahead, and returns its cause so the attempt can run again.
func (s *faultSink) takeConflict() error {
	if s == nil || s.held == nil || !errors.Is(s.held.Err, store.ErrConflict) {
		return nil
	}
	err := s.held.Err
	s.held = nil
	return err
}

// identify names the authenticated client.
func (s *faultSink) identify(clientID string) {
	if s != nil {
		s.clientID = clientID
	}
}

// failToken answers a failure inside the OP with a 500 server_error, or
// 503 when only other requests were in the way, and reports it, at once or through the request's [faultSink].
func failToken(ctx context.Context, w http.ResponseWriter, deps Deps, stage auditevent.FailureStage, err error) {
	failTokenDescribed(ctx, w, deps, stage, err, "")
}

// failTokenDescribed is [failToken] with a fixed error_description.
func failTokenDescribed(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	stage auditevent.FailureStage,
	err error,
	description string,
) {
	reportTokenFault(ctx, deps, stage, err)
	status := http.StatusInternalServerError
	if errors.Is(err, store.ErrConflict) {
		status = http.StatusServiceUnavailable
	}
	endpointsupport.WriteOAuthError(w, status, errServerError, description)
}

// reportTokenFault raises the event of a failure inside the OP, at once or
// through the request's [faultSink].
func reportTokenFault(ctx context.Context, deps Deps, stage auditevent.FailureStage, err error) {
	fault := endpointsupport.ServerFault{Endpoint: auditevent.EndpointToken, Stage: stage, Err: err}
	if deps.faults != nil {
		fault.ClientID, fault.Spent = deps.faults.clientID, deps.faults.spent
	}
	if deps.faults != nil && deps.faults.holding {
		deps.faults.held = &fault
		return
	}
	endpointsupport.ReportServerError(ctx, deps.audit(), fault)
}

// reportHeldFault raises the event of a failure held back while a
// transaction was open.
func reportHeldFault(ctx context.Context, deps Deps) {
	if held := deps.faults.take(); held != nil {
		endpointsupport.ReportServerError(ctx, deps.audit(), *held)
	}
}
