package tokenexchange

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
)

// Audit event names emitted by the token-exchange handler. Values come from
// the same registry as the public op/audit.TokenExchange* constants.
const (
	auditRequested             = string(auditevent.AuditTokenExchangeRequested)
	auditGranted               = string(auditevent.AuditTokenExchangeGranted)
	auditPolicyDenied          = string(auditevent.AuditTokenExchangePolicyDenied)
	auditPolicyError           = string(auditevent.AuditTokenExchangePolicyError)
	auditScopeInflationBlocked = string(auditevent.AuditTokenExchangeScopeInflationBlocked)
	auditAudienceBlocked       = string(auditevent.AuditTokenExchangeAudienceBlocked)
	auditTTLCapped             = string(auditevent.AuditTokenExchangeTTLCapped)
	auditActChainTooDeep       = string(auditevent.AuditTokenExchangeActChainTooDeep)
	auditEmptyScopeRejected    = string(auditevent.AuditTokenExchangeEmptyScopeRejected)
	auditActorEqualsSubject    = string(auditevent.AuditTokenExchangeActorEqualsSubject)
	auditSubjectTokenExternal  = string(auditevent.AuditTokenExchangeSubjectTokenExternal)
	auditActorTokenExternal    = string(auditevent.AuditTokenExchangeActorTokenExternal)
	auditSubjectTokenInvalid   = string(auditevent.AuditTokenExchangeSubjectTokenInvalid)
	auditRefreshIssued         = string(auditevent.AuditTokenExchangeRefreshIssued)
	auditSelfExchange          = string(auditevent.AuditTokenExchangeSelfExchange)
	auditIDJAGIssued           = string(auditevent.AuditTokenExchangeIDJAGIssued)

	// auditSubjectTokenRegistryError fires when a store or the subject
	// projection failed, so a subject_token (or actor_token) could not be
	// judged. The request answers server_error, and the event names the
	// token. Error-level, as every other fault of the OP's own side.
	auditSubjectTokenRegistryError = string(auditevent.AuditTokenExchangeSubjectTokenRegistryError)
)

// emit writes an audit event through the configured emitter, using
// audit.Discard when no emitter was supplied so callers do not need
// to nil-check at every emission site. cause is the error behind a failure,
// which the operational log is to name, or nil.
func (h *Handler) emit(ctx context.Context, name string, level audit.Level, msg, clientID, actor string, extras map[string]any, cause error) {
	audit.OrDiscard(h.audit).Emit(ctx, audit.Event{
		Name:     name,
		Level:    level,
		Message:  msg,
		ClientID: clientID,
		ActorID:  actor,
		Extras:   extras,
		Cause:    cause,
	})
}

// emitPolicyFailed records a policy that answered with an error, and returns
// err for the answer. A request its caller gave up on records nothing.
func (h *Handler) emitPolicyFailed(ctx context.Context, msg, clientID, actor string, err error) error {
	if endpointsupport.CallerLeft(ctx, err) {
		return err
	}
	audit.OrDiscard(h.audit).Emit(ctx, audit.Event{
		Name:     auditPolicyError,
		Level:    audit.LevelError,
		Message:  msg,
		ClientID: clientID,
		ActorID:  actor,
		Extras:   map[string]any{"cause": causePolicyFailed},
		Cause:    err,
	})
	return audit.Logged(err, audit.LevelError)
}

// emitNotJudged records a fault that left a token unjudged, and returns err for
// the answer. A request its caller gave up on records nothing.
func (h *Handler) emitNotJudged(ctx context.Context, msg, clientID string, extras map[string]any, err error) error {
	if endpointsupport.CallerLeft(ctx, err) {
		return err
	}
	h.emit(ctx, auditSubjectTokenRegistryError, audit.LevelError, msg, clientID, "", extras, err)
	return audit.Logged(err, audit.LevelError)
}

// Failure reasons the token lookup reports and the audit translation
// consumes: the first two name a registry or store fault rather than a defect
// in the presented token.
const (
	reasonRegistryError   = "registry_error"
	reasonStoreError      = "store_error"
	reasonExpired         = "expired"
	reasonMissingClaim    = "missing_claim"
	reasonMalformed       = "malformed"
	reasonSubjectUnusable = "subject_unusable"
)
