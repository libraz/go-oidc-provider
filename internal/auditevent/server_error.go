package auditevent

// Endpoint names the endpoint an [AuditEndpointServerError] event reports,
// under the "endpoint" extra.
type Endpoint string

// Endpoint names. The set is closed.
const (
	EndpointBackchannelAuthentication Endpoint = "backchannel_authentication"
	EndpointDeviceAuthorization       Endpoint = "device_authorization"
	EndpointPAR                       Endpoint = "par"
	EndpointToken                     Endpoint = "token"
)

// FailureStage names the step that failed, under the "failure_stage" extra
// of an [AuditEndpointServerError] event.
type FailureStage string

// Failure stages. The set is closed: a new failure site takes one of these
// or adds a row here and to the godoc of op/audit.EndpointServerError.
const (
	// StageCIBARequestSave is the write of a backchannel request.
	StageCIBARequestSave FailureStage = "ciba_request_save"
	// StageClientCertificateRead is the read of the client certificate.
	StageClientCertificateRead FailureStage = "client_certificate_read"
	// StageClientKeysFetch is the fetch of the client's jwks_uri.
	StageClientKeysFetch FailureStage = "client_keys_fetch"
	// StageConfiguration is a dependency the handler was built without.
	StageConfiguration FailureStage = "configuration"
	// StageDPoPProofCheck is the check or the replay mark of a DPoP proof.
	StageDPoPProofCheck FailureStage = "dpop_proof_check"
	// StageDeviceCodeSave is the write of a device code.
	StageDeviceCodeSave FailureStage = "device_code_save"
	// StagePushedRequestEncode is the encoding of a pushed request.
	StagePushedRequestEncode FailureStage = "pushed_request_encode"
	// StagePushedRequestSave is the write of a pushed request.
	StagePushedRequestSave FailureStage = "pushed_request_save"
	// StageRandomGenerate is the read of the random source.
	StageRandomGenerate FailureStage = "random_generate"
)
