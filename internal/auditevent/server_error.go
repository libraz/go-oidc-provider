package auditevent

// Endpoint names the endpoint an [AuditEndpointServerError] event reports,
// under the "endpoint" extra.
type Endpoint string

// Endpoint names. The set is closed.
const (
	EndpointAuthorize                 Endpoint = "authorize"
	EndpointBackchannelAuthentication Endpoint = "backchannel_authentication"
	EndpointDeviceAuthorization       Endpoint = "device_authorization"
	EndpointEndSession                Endpoint = "end_session"
	EndpointGrantManagement           Endpoint = "grant_management"
	EndpointInteraction               Endpoint = "interaction"
	EndpointInteractionCallback       Endpoint = "interaction_callback"
	EndpointIntrospection             Endpoint = "introspection"
	EndpointJWKS                      Endpoint = "jwks"
	EndpointPAR                       Endpoint = "par"
	EndpointRegistration              Endpoint = "registration"
	EndpointRevocation                Endpoint = "revocation"
	EndpointSharedSignals             Endpoint = "shared_signals"
	EndpointToken                     Endpoint = "token"
	EndpointUserInfo                  Endpoint = "userinfo"
)

// FailureStage names the step that failed, under the "failure_stage" extra
// of an [AuditEndpointServerError] event and of the events that report one
// failed step by name.
type FailureStage string

// Failure stages. The set is closed: a new failure site takes one of these
// or adds a row here and to the godoc of op/audit.EndpointServerError.
//
//nolint:gosec // step names, not credentials.
const (
	// StageAccessTokenCheck is the lookup behind an access token.
	StageAccessTokenCheck FailureStage = "access_token_check"
	// StageAccessTokenIssue is the signature or write of an access token.
	StageAccessTokenIssue FailureStage = "access_token_issue"
	// StageAssertionCheck is the check or the replay mark of a jwt-bearer assertion.
	StageAssertionCheck FailureStage = "assertion_check"
	// StageAuthContextRead is a read of how the user authenticated.
	StageAuthContextRead FailureStage = "auth_context_read"
	// StageAuthenticationStep is a step of the login chain.
	StageAuthenticationStep FailureStage = "authentication_step"
	// StageAuthorizationCommit is the write of the grant and its authorization code.
	StageAuthorizationCommit FailureStage = "authorization_commit"
	// StageAuthorizationPrepare is the assembly of a finished authorization.
	StageAuthorizationPrepare FailureStage = "authorization_prepare"
	// StageAuthorizationResponse is the signature, encryption or rendering of the answer to the client.
	StageAuthorizationResponse FailureStage = "authorization_response"
	// StageAuthTimeRead is the auth_time an ID Token must carry.
	StageAuthTimeRead FailureStage = "auth_time_read"
	// StageCIBARequestLookup is a read of a backchannel request.
	StageCIBARequestLookup FailureStage = "ciba_request_lookup"
	// StageCIBARequestRedeem is the consumption of a backchannel request.
	StageCIBARequestRedeem FailureStage = "ciba_request_redeem"
	// StageCIBARequestSave is the write of a backchannel request.
	StageCIBARequestSave FailureStage = "ciba_request_save"
	// StageClaimsBuild is the assembly of a claim set.
	StageClaimsBuild FailureStage = "claims_build"
	// StageClientAuthentication is the check of the client's credentials.
	StageClientAuthentication FailureStage = "client_authentication"
	// StageClientCertificateRead is the read of the client certificate.
	StageClientCertificateRead FailureStage = "client_certificate_read"
	// StageClientDelete is the deletion of a client record.
	StageClientDelete FailureStage = "client_delete"
	// StageClientKeysFetch is the fetch of the client's jwks_uri.
	StageClientKeysFetch FailureStage = "client_keys_fetch"
	// StageClientLookup is a read of the client record.
	StageClientLookup FailureStage = "client_lookup"
	// StageClientSave is the write of a client record.
	StageClientSave FailureStage = "client_save"
	// StageCodeLookup is a read of an authorization code.
	StageCodeLookup FailureStage = "code_lookup"
	// StageCodeRedeem is the consumption of an authorization code.
	StageCodeRedeem FailureStage = "code_redeem"
	// StageConfiguration is a dependency the handler was built without.
	StageConfiguration FailureStage = "configuration"
	// StageCookieBuild is the build of a cookie.
	StageCookieBuild FailureStage = "cookie_build"
	// StageCustomGrant is a custom grant's handler or the response it returned.
	StageCustomGrant FailureStage = "custom_grant"
	// StageDeviceCodeLookup is a read of a device code.
	StageDeviceCodeLookup FailureStage = "device_code_lookup"
	// StageDeviceCodeRedeem is the consumption of a device code.
	StageDeviceCodeRedeem FailureStage = "device_code_redeem"
	// StageDeviceCodeSave is the write of a device code.
	StageDeviceCodeSave FailureStage = "device_code_save"
	// StageDPoPProofCheck is the check or the replay mark of a DPoP proof.
	StageDPoPProofCheck FailureStage = "dpop_proof_check"
	// StageGrantClosureCheck is the read that tells whether a grant is revoked.
	StageGrantClosureCheck FailureStage = "grant_closure_check"
	// StageGrantRevoke is the revocation of a grant and its tokens.
	StageGrantRevoke FailureStage = "grant_revoke"
	// StageGrantLookup is a read of the grant record.
	StageGrantLookup FailureStage = "grant_lookup"
	// StageIDTokenEncrypt is the encryption of an ID Token.
	StageIDTokenEncrypt FailureStage = "id_token_encrypt"
	// StageIDTokenIssue is the signature of an ID Token.
	StageIDTokenIssue FailureStage = "id_token_issue"
	// StageInitialTokenLookup is a read of an initial access token.
	StageInitialTokenLookup FailureStage = "initial_token_lookup"
	// StageInitialTokenRedeem is the use of an initial access token.
	StageInitialTokenRedeem FailureStage = "initial_token_redeem"
	// StageIssuerKeysFetch is the fetch of a trusted issuer's keys.
	StageIssuerKeysFetch FailureStage = "issuer_keys_fetch"
	// StageInteractionDecode is the decoding of a stored interaction.
	StageInteractionDecode FailureStage = "interaction_decode"
	// StageInteractionLookup is a read of an interaction.
	StageInteractionLookup FailureStage = "interaction_lookup"
	// StageInteractionSave is a write or removal of an interaction.
	StageInteractionSave FailureStage = "interaction_save"
	// StagePageRender is the run of the embedder's page template.
	StagePageRender FailureStage = "page_render"
	// StagePollEvaluate is the judgement of a poll.
	StagePollEvaluate FailureStage = "poll_evaluate"
	// StagePriorAccessTokenRevoke is the revocation of the access token a refresh replaces.
	StagePriorAccessTokenRevoke FailureStage = "prior_access_token_revoke"
	// StagePushedRequestDecode is the decoding of a stored pushed request.
	StagePushedRequestDecode FailureStage = "pushed_request_decode"
	// StagePushedRequestEncode is the encoding of a pushed request.
	StagePushedRequestEncode FailureStage = "pushed_request_encode"
	// StagePushedRequestLookup is a read of a pushed request.
	StagePushedRequestLookup FailureStage = "pushed_request_lookup"
	// StagePushedRequestSave is the write of a pushed request.
	StagePushedRequestSave FailureStage = "pushed_request_save"
	// StageRandomGenerate is the read of the random source.
	StageRandomGenerate FailureStage = "random_generate"
	// StageRefreshResponseLookup is a read of the answer kept for a repeated refresh.
	StageRefreshResponseLookup FailureStage = "refresh_response_lookup"
	// StageRefreshTokenIssue is the write of a refresh token.
	StageRefreshTokenIssue FailureStage = "refresh_token_issue"
	// StageRefreshTokenLookup is a read of a refresh token.
	StageRefreshTokenLookup FailureStage = "refresh_token_lookup"
	// StageRefreshTokenRedeem is the consumption of a refresh token.
	StageRefreshTokenRedeem FailureStage = "refresh_token_redeem"
	// StageRefreshTransaction is the start or commit of a refresh transaction.
	StageRefreshTransaction FailureStage = "refresh_transaction"
	// StageRegistrationTokenLookup is a read of a registration access token.
	StageRegistrationTokenLookup FailureStage = "registration_token_lookup"
	// StageRegistrationTokenSave is the write of a registration access token.
	StageRegistrationTokenSave FailureStage = "registration_token_save"
	// StageRequestObjectCheck is the check or the replay mark of a request object.
	StageRequestObjectCheck FailureStage = "request_object_check"
	// StageRequestObjectFetch is the fetch of the client's request_uri.
	StageRequestObjectFetch FailureStage = "request_object_fetch"
	// StageResponseEncode is the encoding of a response body.
	StageResponseEncode FailureStage = "response_encode"
	// StageResponseEncrypt is the encryption of a response to the client.
	StageResponseEncrypt FailureStage = "response_encrypt"
	// StageResponseSign is the signature of a response.
	StageResponseSign FailureStage = "response_sign"
	// StageSectorIdentifierFetch is the fetch of a sector_identifier_uri document.
	StageSectorIdentifierFetch FailureStage = "sector_identifier_fetch"
	// StageSessionDestroy is the deletion of a session at logout.
	StageSessionDestroy FailureStage = "session_destroy"
	// StageSessionLookup is a read of a browser session.
	StageSessionLookup FailureStage = "session_lookup"
	// StageSessionSave is a write of a browser session.
	StageSessionSave FailureStage = "session_save"
	// StageSSFEventLookup is a read of queued security events.
	StageSSFEventLookup FailureStage = "ssf_event_lookup"
	// StageSSFEventSave is a write or acknowledgement of security events.
	StageSSFEventSave FailureStage = "ssf_event_save"
	// StageSSFStreamDelete is the deletion of a shared signals stream.
	StageSSFStreamDelete FailureStage = "ssf_stream_delete"
	// StageSSFStreamLookup is a read of a shared signals stream.
	StageSSFStreamLookup FailureStage = "ssf_stream_lookup"
	// StageSSFStreamSave is a write or deletion of a shared signals stream.
	StageSSFStreamSave FailureStage = "ssf_stream_save"
	// StageSubjectResolve is the resolver of a jwt-bearer assertion's subject.
	StageSubjectResolve FailureStage = "subject_resolve"
	// StageSubjectProject is the derivation of the client's subject identifier.
	StageSubjectProject FailureStage = "subject_project"
	// StageTokenIssue is the issue of the tokens for a polled request.
	StageTokenIssue FailureStage = "token_issue"
	// StageTokenRevoke is the revocation of a presented token.
	StageTokenRevoke FailureStage = "token_revoke"
	// StageUserLookup is a read of the user record.
	StageUserLookup FailureStage = "user_lookup"
)

// FailureExtras returns the two members a failure event names its fault
// with. The error text is never one of them: a store's or signer's may hold
// identifiers or credentials. retryable is false when a one-time credential
// of the request may already be used up.
func FailureExtras(stage FailureStage, retryable bool) map[string]any {
	return map[string]any{"failure_stage": string(stage), "retryable": retryable}
}
