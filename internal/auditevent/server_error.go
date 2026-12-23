package auditevent

// Endpoint names the endpoint an [AuditEndpointServerError] event reports,
// under the "endpoint" extra.
type Endpoint string

// Endpoint names. The set is closed.
const (
	EndpointBackchannelAuthentication Endpoint = "backchannel_authentication"
	EndpointDeviceAuthorization       Endpoint = "device_authorization"
	EndpointEndSession                Endpoint = "end_session"
	EndpointGrantManagement           Endpoint = "grant_management"
	EndpointIntrospection             Endpoint = "introspection"
	EndpointJWKS                      Endpoint = "jwks"
	EndpointPAR                       Endpoint = "par"
	EndpointSharedSignals             Endpoint = "shared_signals"
	EndpointToken                     Endpoint = "token"
	EndpointUserInfo                  Endpoint = "userinfo"
)

// FailureStage names the step that failed, under the "failure_stage" extra
// of an [AuditEndpointServerError] event.
type FailureStage string

// Failure stages. The set is closed: a new failure site takes one of these
// or adds a row here and to the godoc of op/audit.EndpointServerError.
const (
	// StageAccessTokenCheck is the lookup behind an access token.
	StageAccessTokenCheck FailureStage = "access_token_check"
	// StageCIBARequestSave is the write of a backchannel request.
	StageCIBARequestSave FailureStage = "ciba_request_save"
	// StageClaimsBuild is the assembly of a claim set.
	StageClaimsBuild FailureStage = "claims_build"
	// StageClientCertificateRead is the read of the client certificate.
	StageClientCertificateRead FailureStage = "client_certificate_read"
	// StageClientKeysFetch is the fetch of the client's jwks_uri.
	StageClientKeysFetch FailureStage = "client_keys_fetch"
	// StageClientLookup is a read of the client record.
	StageClientLookup FailureStage = "client_lookup"
	// StageConfiguration is a dependency the handler was built without.
	StageConfiguration FailureStage = "configuration"
	// StageDPoPProofCheck is the check or the replay mark of a DPoP proof.
	StageDPoPProofCheck FailureStage = "dpop_proof_check"
	// StageDeviceCodeSave is the write of a device code.
	StageDeviceCodeSave FailureStage = "device_code_save"
	// StageGrantLookup is a read of the grant record.
	StageGrantLookup FailureStage = "grant_lookup"
	// StagePageRender is the run of the embedder's page template.
	StagePageRender FailureStage = "page_render"
	// StagePushedRequestEncode is the encoding of a pushed request.
	StagePushedRequestEncode FailureStage = "pushed_request_encode"
	// StagePushedRequestSave is the write of a pushed request.
	StagePushedRequestSave FailureStage = "pushed_request_save"
	// StageRandomGenerate is the read of the random source.
	StageRandomGenerate FailureStage = "random_generate"
	// StageResponseEncode is the encoding of a response body.
	StageResponseEncode FailureStage = "response_encode"
	// StageResponseEncrypt is the encryption of a response to the client.
	StageResponseEncrypt FailureStage = "response_encrypt"
	// StageResponseSign is the signature of a response.
	StageResponseSign FailureStage = "response_sign"
	// StageSSFEventLookup is a read of queued security events.
	StageSSFEventLookup FailureStage = "ssf_event_lookup"
	// StageSSFEventSave is a write or acknowledgement of security events.
	StageSSFEventSave FailureStage = "ssf_event_save"
	// StageSSFStreamLookup is a read of a shared signals stream.
	StageSSFStreamLookup FailureStage = "ssf_stream_lookup"
	// StageSSFStreamSave is a write or deletion of a shared signals stream.
	StageSSFStreamSave FailureStage = "ssf_stream_save"
	// StageUserLookup is a read of the user record.
	StageUserLookup FailureStage = "user_lookup"
)
