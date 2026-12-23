package discovery_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/discovery"
)

const (
	grantCode      = "authorization_code"
	grantRefresh   = "refresh_token"
	grantCC        = "client_credentials"
	grantDevice    = "urn:ietf:params:oauth:grant-type:device_code"
	grantCIBA      = "urn:openid:params:grant-type:ciba"
	grantAssertion = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	grantExchange  = "urn:ietf:params:oauth:grant-type:token-exchange"
)

func hasGrant(in discovery.Input, grants ...string) bool {
	return slices.ContainsFunc(grants, func(g string) bool { return slices.Contains(in.GrantsSupported, g) })
}

// Each rule states when a member may appear for an OP whose other features
// are all on.
func always(discovery.Input) bool { return true }

func authorize(in discovery.Input) bool { return hasGrant(in, grantCode) }

func openIDScope(in discovery.Input) bool {
	return hasGrant(in, grantCode, grantRefresh, grantDevice, grantCIBA, grantExchange)
}

func requestObject(in discovery.Input) bool {
	return in.Features.JAR && hasGrant(in, grantCode, grantCIBA)
}

func cibaGrant(in discovery.Input) bool { return hasGrant(in, grantCIBA) }

func cibaRequestObject(in discovery.Input) bool { return in.Features.JAR && cibaGrant(in) }

func deviceGrant(in discovery.Input) bool { return hasGrant(in, grantDevice) }

func registration(in discovery.Input) bool { return authorize(in) }

func requestURI(in discovery.Input) bool { return in.Features.JAR && authorize(in) }

// memberRules names every member of the document. A new member fails the test
// until it states which grants it belongs to.
var memberRules = map[string]func(discovery.Input) bool{
	// Not tied to a grant, or REQUIRED by OIDC Discovery 1.0 §3.
	"issuer":                                                   always,
	"jwks_uri":                                                 always,
	"response_types_supported":                                 always,
	"subject_types_supported":                                  always,
	"id_token_signing_alg_values_supported":                    always,
	"token_endpoint":                                           always,
	"grant_types_supported":                                    always,
	"scopes_supported":                                         always,
	"token_endpoint_auth_methods_supported":                    always,
	"token_endpoint_auth_signing_alg_values_supported":         always,
	"introspection_endpoint":                                   always,
	"introspection_endpoint_auth_methods_supported":            always,
	"introspection_endpoint_auth_signing_alg_values_supported": always,
	"introspection_signing_alg_values_supported":               always,
	"introspection_encryption_alg_values_supported":            always,
	"introspection_encryption_enc_values_supported":            always,
	"revocation_endpoint":                                      always,
	"revocation_endpoint_auth_methods_supported":               always,
	"revocation_endpoint_auth_signing_alg_values_supported":    always,
	"dpop_signing_alg_values_supported":                        always,
	"tls_client_certificate_bound_access_tokens":               always,
	"grant_management_endpoint":                                always,
	"grant_management_actions_supported":                       always,
	"backchannel_logout_session_supported":                     always,
	"request_parameter_supported":                              always,
	"request_uri_parameter_supported":                          always,
	"authorization_grant_profiles_supported":                   always,
	"identity_chaining_requested_token_types_supported":        always,

	// Published as the op layer hands them over.
	"acr_values_supported":                  always,
	"authorization_details_types_supported": always,
	"claims_supported":                      always,
	"mtls_endpoint_aliases":                 always,
	"op_policy_uri":                         always,
	"op_tos_uri":                            always,
	"service_documentation":                 always,
	"ui_locales_supported":                  always,

	// Describe /authorize, its parameters and responses, or need its sessions.
	"authorization_endpoint":                         authorize,
	"end_session_endpoint":                           authorize,
	"backchannel_logout_supported":                   authorize,
	"response_modes_supported":                       authorize,
	"code_challenge_methods_supported":               authorize,
	"prompt_values_supported":                        authorize,
	"claims_parameter_supported":                     authorize,
	"authorization_response_iss_parameter_supported": authorize,
	"grant_management_action_required":               authorize,

	// Registration admits only authorization_code clients.
	"registration_endpoint":                        registration,
	"registration_endpoint_auth_methods_supported": registration,

	// Only /authorize reads a request_uri, and only it requires a signed request.
	"require_request_uri_registration": requestURI,
	"require_signed_request_object":    requestURI,

	// Need a grant that admits the openid scope.
	"userinfo_endpoint":                        openIDScope,
	"userinfo_signing_alg_values_supported":    openIDScope,
	"userinfo_encryption_alg_values_supported": openIDScope,
	"userinfo_encryption_enc_values_supported": openIDScope,
	"id_token_encryption_alg_values_supported": openIDScope,
	"id_token_encryption_enc_values_supported": openIDScope,

	// Need an endpoint that reads request objects: /authorize or CIBA.
	"request_object_signing_alg_values_supported":    requestObject,
	"request_object_encryption_alg_values_supported": requestObject,
	"request_object_encryption_enc_values_supported": requestObject,

	// Describe the CIBA endpoint.
	"backchannel_authentication_endpoint":        cibaGrant,
	"backchannel_token_delivery_modes_supported": cibaGrant,

	"backchannel_authentication_request_signing_alg_values_supported": cibaRequestObject,

	"device_authorization_endpoint": deviceGrant,
}

// offWithoutTheGrant names the members of the features the op layer refuses or
// leaves off without authorization_code, and one that is never true.
var offWithoutTheGrant = []string{
	"pushed_authorization_request_endpoint", "require_pushed_authorization_requests",
	"authorization_signing_alg_values_supported",
	"authorization_encryption_alg_values_supported", "authorization_encryption_enc_values_supported",
	"client_id_metadata_document_supported",
	"backchannel_user_code_parameter_supported",
}

// TestMemberRules_NameEveryMember keeps the table complete.
func TestMemberRules_NameEveryMember(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeFor[discovery.Document]()
	for i := range typ.NumField() {
		member, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if member == "-" {
			continue
		}
		if _, ok := memberRules[member]; !ok && !slices.Contains(offWithoutTheGrant, member) {
			t.Errorf("%s has no rule; add it to memberRules", member)
		}
	}
}

// grantSets returns every subset of the grants, the empty one left out.
func grantSets() [][]string {
	all := []string{grantCode, grantRefresh, grantCC, grantDevice, grantCIBA, grantAssertion, grantExchange}
	var sets [][]string
	for bits := 1; bits < 1<<len(all); bits++ {
		var set []string
		for i, g := range all {
			if bits&(1<<i) != 0 {
				set = append(set, g)
			}
		}
		sets = append(sets, set)
	}
	return sets
}

// gatedInput is an OP with every option on that its grants allow. PAR, JARM
// and client ID metadata documents are refused or left off by the op layer
// without authorization_code, so they stay off here.
func gatedInput(grants []string, jar bool) discovery.Input {
	in := allFeaturesInput()
	in.GrantsSupported = grants
	in.Features.AuthorizeEndpoint = slices.Contains(grants, grantCode)
	in.Features.DeviceCodeGrant = slices.Contains(grants, grantDevice)
	in.Features.CIBAGrant = slices.Contains(grants, grantCIBA)
	in.Features.JAR = jar
	in.Features.PAR, in.Features.JARM, in.RequirePAR = false, false, false
	in.ClientIDMetadataDocuments = false
	in.ClaimsParameterSupported = true
	in.RequireSignedRequestObject = true
	in.ACRValuesSupported = []string{"urn:example:acr"}
	in.ClaimsSupported = []string{"sub"}
	in.AuthorizationDetailsTypesSupported = []string{"payment"}
	in.Metadata = discovery.Metadata{
		ServiceDocumentation: "https://idp.example.com/docs",
		OPPolicyURI:          "https://idp.example.com/policy",
		OPTermsOfServiceURI:  "https://idp.example.com/tos",
		UILocalesSupported:   []string{"en"},
		MTLSEndpointAliases:  map[string]string{"userinfo_endpoint": "https://mtls.example.com/oidc/userinfo"},
	}
	return in
}

// TestBuild_MembersFollowTheGrants compares the member set of the document
// with memberRules for every combination of grants.
//
// Spec: RFC 8414 §2 / OIDC Discovery 1.0 §3.
func TestBuild_MembersFollowTheGrants(t *testing.T) {
	t.Parallel()
	for _, grants := range grantSets() {
		for _, jar := range []bool{true, false} {
			in := gatedInput(grants, jar)
			name := fmt.Sprintf("%s jar=%t", strings.Join(grants, "+"), jar)
			doc := wireDocument(t, in)
			for member := range doc {
				rule, known := memberRules[member]
				if !known {
					t.Fatalf("%s: member %s has no rule; add it to memberRules", name, member)
				}
				if !rule(in) {
					t.Errorf("%s: %s = %v is advertised; no enabled grant can use it", name, member, doc[member])
				}
			}
			for member, rule := range memberRules {
				if _, present := doc[member]; !present && rule(in) {
					t.Errorf("%s: %s is missing", name, member)
				}
			}
			checkGatedValues(t, name, in, doc)
		}
	}
}

// checkGatedValues covers the members that stay and change their value.
func checkGatedValues(t *testing.T, name string, in discovery.Input, doc map[string]any) {
	t.Helper()
	types, actions := []any{}, []any{"query", "revoke"}
	if authorize(in) {
		types, actions = []any{"code"}, []any{"create", "replace", "merge", "query", "revoke"}
	}
	for member, want := range map[string]any{
		"response_types_supported":           types,
		"grant_management_actions_supported": actions,
		"request_parameter_supported":        requestObject(in),
		"request_uri_parameter_supported":    requestURI(in),
	} {
		if got := doc[member]; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %s = %v, want %v", name, member, got, want)
		}
	}
}

func wireDocument(t *testing.T, in discovery.Input) map[string]any {
	t.Helper()
	raw, err := json.Marshal(discovery.Build(in))
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	return doc
}

// TestValidateMTLSEndpointAliases_FollowTheGrants refuses an alias for an
// endpoint the grants keep out of the document.
func TestValidateMTLSEndpointAliases_FollowTheGrants(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{"registration_endpoint", "userinfo_endpoint"} {
		meta := discovery.Metadata{MTLSEndpointAliases: map[string]string{endpoint: "https://mtls.example.com/x"}}
		if err := discovery.ValidateMTLSEndpointAliases(meta, gatedInput([]string{grantCC}, false)); err == nil {
			t.Errorf("%s: alias accepted for a client_credentials-only OP", endpoint)
		}
		if err := discovery.ValidateMTLSEndpointAliases(meta, gatedInput([]string{grantCode}, false)); err != nil {
			t.Errorf("%s: alias refused with authorization_code: %v", endpoint, err)
		}
	}
}
