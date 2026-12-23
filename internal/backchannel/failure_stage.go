package backchannel

import (
	"context"
	"errors"
	"net"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/netsec"
	"github.com/libraz/go-oidc-provider/internal/securefetch"
)

// Failure stages of the back-channel events, beside the store reads named in
// [auditevent]. op/audit.LogoutBackChannelFailed documents the set.
const (
	stageFanOutCapacity    auditevent.FailureStage = "fanout_capacity"
	stageSubjectProjection auditevent.FailureStage = "subject_projection"
	stageTargetResolution  auditevent.FailureStage = "target_resolution"
	stageLogoutSign        auditevent.FailureStage = "logout_token_sign"

	stageDelivery        auditevent.FailureStage = "delivery"
	stageDeliveryBlocked auditevent.FailureStage = "delivery_blocked"
	stageDeliveryStatus  auditevent.FailureStage = "delivery_status"
	stageDeliveryTimeout auditevent.FailureStage = "delivery_timeout"
)

// errAudienceLookup marks a [Coordinator.Notify] error raised before any
// client was looked at.
var errAudienceLookup = errors.New("backchannel: list the subject's clients")

// DeliveryStage names how one outbound POST of a signed token failed: refused
// by the network policy before it was sent, answered with a status other than
// success, out of time, or anything else.
func DeliveryStage(err error) auditevent.FailureStage {
	var netErr net.Error
	switch {
	case errors.Is(err, ErrPrivateNetworkBlocked), netsec.IsRequestRefusal(err):
		return stageDeliveryBlocked
	case errors.Is(err, securefetch.ErrUnexpectedStatus):
		return stageDeliveryStatus
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return stageDeliveryTimeout
	default:
		return stageDelivery
	}
}
