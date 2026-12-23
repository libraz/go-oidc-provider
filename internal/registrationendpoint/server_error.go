package registrationendpoint

import (
	"context"
	"errors"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
)

// errNoInitialToken marks a registration that reached the redemption of an
// initial access token without one.
var errNoInitialToken = errors.New("registration: no initial access token to redeem")

// serverFault names the step that failed for a reason inside the OP.
// clientID is empty until the request has proved which client it manages.
func serverFault(stage auditevent.FailureStage, clientID string, err error) endpointsupport.ServerFault {
	return endpointsupport.ServerFault{
		Endpoint: auditevent.EndpointRegistration, Stage: stage, ClientID: clientID, Err: err,
	}
}

// failRegistration reports fault and answers it with a 500 server_error.
func failRegistration(ctx context.Context, w http.ResponseWriter, deps Deps, fault endpointsupport.ServerFault) {
	endpointsupport.FailServerError(ctx, w, deps.audit(), fault)
}
