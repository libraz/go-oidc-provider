package tokenexchange

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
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
	// token. Warn-level: a healthy deployment should never emit it.
	auditSubjectTokenRegistryError = string(auditevent.AuditTokenExchangeSubjectTokenRegistryError)
)

// emit writes an audit event through the configured emitter, using
// audit.Discard when no emitter was supplied so callers do not need
// to nil-check at every emission site.
func (h *Handler) emit(ctx context.Context, name string, level audit.Level, msg, clientID, actor string, extras map[string]any) {
	audit.OrDiscard(h.audit).Emit(ctx, audit.Event{
		Name:     name,
		Level:    level,
		Message:  msg,
		ClientID: clientID,
		ActorID:  actor,
		Extras:   extras,
	})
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
