package scenarios_test

// Catalog: test/scenarios/catalog/discovery.yaml (DIS-NNN)
// Spec:
//   - OpenID Connect Discovery 1.0 §3, §4
//   - RFC 8414 — OAuth 2.0 Authorization Server Metadata
//   - RFC 8615 — Well-Known URIs
//   - RFC 9207 — `authorization_response_iss_parameter_supported`

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const wellKnownOIDC = "/.well-known/openid-configuration"

// fetchDiscovery issues a GET against the OP's discovery endpoint and
// returns the status code, response headers, and decoded JSON document.
// The body is closed before returning so callers do not have to manage
// it.
func fetchDiscovery(tb testing.TB, base string) (int, http.Header, map[string]any) {
	tb.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+wellKnownOIDC, http.NoBody)
	if err != nil {
		tb.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tb.Fatalf("GET %s: %v", req.URL, err)
	}
	defer resp.Body.Close()

	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		tb.Fatalf("decode discovery body: %v", err)
	}
	return resp.StatusCode, resp.Header.Clone(), doc
}

// TestScenario_DIS_001_DiscoveryServedWith200JSON checks that the
// discovery endpoint replies 200 with `application/json`.
//
// Spec: OIDC Discovery §4 / RFC 8414 §3.
func TestScenario_DIS_001_DiscoveryServedWith200JSON(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t)

	status, headers, _ := fetchDiscovery(t, p.Server.URL)
	if status != http.StatusOK {
		t.Fatalf("status=%d want 200", status)
	}
	if got := headers.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type=%q want application/json prefix", got)
	}
}

// TestScenario_DIS_020_MandatoryOIDCMetadataFieldsPresent verifies the
// hard-required OIDC Discovery §3 fields are in every default response.
//
// Spec: OIDC Discovery §3.
func TestScenario_DIS_020_MandatoryOIDCMetadataFieldsPresent(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t)

	_, _, doc := fetchDiscovery(t, p.Server.URL)

	required := []string{
		"issuer",
		"authorization_endpoint",
		"token_endpoint",
		"jwks_uri",
		"response_types_supported",
		"subject_types_supported",
		"id_token_signing_alg_values_supported",
	}
	for _, key := range required {
		if _, ok := doc[key]; !ok {
			t.Errorf("discovery doc missing required field %q", key)
		}
	}
	if got, _ := doc["issuer"].(string); got != p.Issuer {
		t.Errorf("issuer=%q want %q", got, p.Issuer)
	}
}

// TestScenario_DIS_022_FeatureEndpointsAdvertisedWhenEnabled covers the
// catalog row's positive and negative facets: opt-in feature endpoints
// MUST appear in discovery iff the matching feature is enabled.
//
// `end_session_endpoint` is excluded from the "hidden by default" facet
// because the OP enables RP-Initiated Logout by default;
// `backchannel_authentication_endpoint` is excluded until the CIBA
// feature lands.
//
// Spec: RFC 8414 §3, RFC 9126 §5, RFC 7662 §2.
func TestScenario_DIS_022_FeatureEndpointsAdvertisedWhenEnabled(t *testing.T) {
	t.Parallel()

	t.Run("hidden by default", func(t *testing.T) {
		t.Parallel()
		p := testkit.NewProvider(t)
		_, _, doc := fetchDiscovery(t, p.Server.URL)
		hidden := []string{
			"pushed_authorization_request_endpoint",
			"introspection_endpoint",
			"revocation_endpoint",
			"device_authorization_endpoint",
		}
		for _, key := range hidden {
			if _, ok := doc[key]; ok {
				t.Errorf("discovery doc must NOT advertise %q without the corresponding feature", key)
			}
		}
	})

	t.Run("PAR + Introspect enabled", func(t *testing.T) {
		t.Parallel()
		p := testkit.NewProvider(t,
			testkit.WithOptions(
				op.WithFeature(feature.PAR),
				op.WithFeature(feature.Introspect),
			),
		)
		_, _, doc := fetchDiscovery(t, p.Server.URL)
		parURL, _ := doc["pushed_authorization_request_endpoint"].(string)
		if !strings.HasPrefix(parURL, p.Issuer) || !strings.HasSuffix(parURL, "/par") {
			t.Errorf("pushed_authorization_request_endpoint=%q must be advertised under issuer", parURL)
		}
		introspectURL, _ := doc["introspection_endpoint"].(string)
		if !strings.HasPrefix(introspectURL, p.Issuer) || !strings.HasSuffix(introspectURL, "/introspect") {
			t.Errorf("introspection_endpoint=%q must be advertised under issuer", introspectURL)
		}
	})
}

// --- Pending bindings --------------------------------------------------
//
// The functions below establish a 1:1 mapping between catalog rows in
// test/scenarios/catalog/discovery.yaml and Go test names. They Skip
// until the behaviour test is wired so `scripts/scenario.sh coverage`
// reports the binding.
//
// To activate one: replace the t.Skip body with the actual assertions,
// flip the row's status to "active" in discovery.yaml, and update the
// test function's doc comment with the spec citation.

// TestScenario_DIS_002_DiscoveryDoesNotBindEntities verifies that the
// discovery endpoint is unauthenticated and stateless: a fresh GET
// MUST NOT mint a session cookie, MUST NOT emit a client/session/token
// audit event, and MUST NOT depend on any prior entity in the store.
//
// Spec: OIDC Discovery §4 (the document is published at a well-known
// location and is not gated by any authentication context).
func TestScenario_DIS_002_DiscoveryDoesNotBindEntities(t *testing.T) {
	t.Parallel()

	audit := scenariokit.NewAuditCapture()
	p := testkit.NewProvider(t, testkit.WithOptions(op.WithAuditLogger(audit.Logger())))

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, p.Server.URL+wellKnownOIDC, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET discovery: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200", resp.StatusCode)
	}
	if cookies := resp.Cookies(); len(cookies) != 0 {
		t.Errorf("discovery response set %d cookie(s); the endpoint must be stateless: %+v", len(cookies), cookies)
	}
	for _, ev := range audit.Events() {
		// The discovery handler is unauthenticated and stateless;
		// any client/session/token-bound audit event leaking from
		// it would be a regression. Audit events for OP self-state
		// (e.g. provider startup) are permitted.
		switch {
		case strings.HasPrefix(ev.Name, "client."),
			strings.HasPrefix(ev.Name, "session."),
			strings.HasPrefix(ev.Name, "token."),
			strings.HasPrefix(ev.Name, "grant."),
			strings.HasPrefix(ev.Name, "login."):
			t.Errorf("discovery emitted audit event %q (must not bind to any client/session/token entity)", ev.Name)
		}
	}
}

// TestScenario_DIS_003_EmbedderExtraPropertiesMerge verifies that
// embedder-injected static metadata (RFC 8414 §2 "service_documentation")
// AND arbitrary passthrough keys reach the discovery JSON at the top
// level. The OP merges the embedder-supplied map into the document at
// build time so RPs see the union of OP-controlled fields and
// embedder extensions.
//
// Spec: OIDC Discovery §4 / RFC 8414 §3.
func TestScenario_DIS_003_EmbedderExtraPropertiesMerge(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t,
		testkit.WithOptions(
			op.WithDiscoveryMetadata(op.DiscoveryMetadata{
				ServiceDocumentation: "https://idp.example.com/docs",
				Extra: map[string]any{
					"x_custom_thing": "frobnicate",
				},
			}),
		),
	)

	_, _, doc := fetchDiscovery(t, p.Server.URL)
	if got, _ := doc["service_documentation"].(string); got != "https://idp.example.com/docs" {
		t.Errorf("service_documentation=%q want %q",
			got, "https://idp.example.com/docs")
	}
	if got, _ := doc["x_custom_thing"].(string); got != "frobnicate" {
		t.Errorf("x_custom_thing=%q want %q (passthrough Extra key did not reach the wire)",
			got, "frobnicate")
	}
}

// TestScenario_DIS_004_EmbedderCannotOverrideOPControlledFields pins
// the override-deny invariant: an embedder MUST NOT be able to inject
// a value for an OP-controlled field through op.WithDiscoveryMetadata.
// op.New surfaces a configuration error that names the offending key,
// so a typo cannot silently shadow a protocol-defining field.
//
// Spec: RFC 8414 §3 (the OP owns the protocol-shaping metadata).
func TestScenario_DIS_004_EmbedderCannotOverrideOPControlledFields(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	cookieKey := testkit.NewCookieKey(t)

	const offending = "authorization_endpoint"
	_, err = op.New(
		op.WithIssuer("https://idp.testkit.invalid"),
		op.WithStore(inmem.New()),
		op.WithKeyset(op.Keyset{{KeyID: "dis-004-sig", Signer: priv}}),
		op.WithCookieKeys(cookieKey),
		op.WithDiscoveryMetadata(op.DiscoveryMetadata{
			Extra: map[string]any{
				offending: "https://attacker.example.com/auth",
			},
		}),
	)
	if err == nil {
		t.Fatal("expected error when WithDiscoveryMetadata.Extra overrides authorization_endpoint, got nil")
	}
	var typed *op.Error
	if !errors.As(err, &typed) {
		t.Fatalf("err = %v, want *op.Error", err)
	}
	if !strings.Contains(err.Error(), offending) {
		t.Errorf("err = %v, want it to mention %q", err, offending)
	}
}

// TestScenario_DIS_010_KnownErrorReturnsJSONEnvelope is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_010_KnownErrorReturnsJSONEnvelope(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-010 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_011_DiscoveryErrorAuditEvent is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_011_DiscoveryErrorAuditEvent(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-011 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_012_UnknownExceptionReturnsServerError is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_012_UnknownExceptionReturnsServerError(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-012 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_013_ServerErrorAuditEvent is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_013_ServerErrorAuditEvent(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-013 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_021_RFC8414MetadataFieldsPresent verifies that
// every RFC 8414 §2 metadata field the catalog row enumerates is
// served when the OP is configured for it. The fields split into two
// classes:
//
//   - Default-on: response_modes_supported (gated on the JARM feature
//     in the current implementation), grant_types_supported,
//     token_endpoint_auth_methods_supported. The first is enabled here
//     by turning on the JARM feature; the latter two are present in
//     every default discovery document.
//   - Embedder-supplied: service_documentation, ui_locales_supported,
//     op_policy_uri, op_tos_uri. Injected via op.WithDiscoveryMetadata.
//
// Spec: RFC 8414 §2.
func TestScenario_DIS_021_RFC8414MetadataFieldsPresent(t *testing.T) {
	t.Parallel()

	const (
		wantServiceDoc = "https://idp.example.com/docs"
		wantPolicy     = "https://idp.example.com/policy"
		wantTOS        = "https://idp.example.com/tos"
	)
	wantLocales := []string{"ja-JP", "en-US"}

	p := testkit.NewProvider(t,
		testkit.WithOptions(
			op.WithFeature(feature.JARM),
			op.WithDiscoveryMetadata(op.DiscoveryMetadata{
				ServiceDocumentation: wantServiceDoc,
				OPPolicyURI:          wantPolicy,
				OPTermsOfServiceURI:  wantTOS,
				UILocalesSupported:   wantLocales,
			}),
		),
	)

	_, _, doc := fetchDiscovery(t, p.Server.URL)

	// Default-on RFC 8414 §2 array fields. grant_types_supported and
	// token_endpoint_auth_methods_supported are advertised by every
	// build; response_modes_supported is JARM-gated and the option
	// above turns the feature on.
	for _, key := range []string{
		"response_modes_supported",
		"grant_types_supported",
		"token_endpoint_auth_methods_supported",
	} {
		arr, ok := doc[key].([]any)
		if !ok {
			t.Errorf("%s missing or not an array: %T (%v)", key, doc[key], doc[key])
			continue
		}
		if len(arr) == 0 {
			t.Errorf("%s is empty: %v", key, arr)
		}
	}

	// Embedder-supplied scalar fields.
	stringChecks := map[string]string{
		"service_documentation": wantServiceDoc,
		"op_policy_uri":         wantPolicy,
		"op_tos_uri":            wantTOS,
	}
	for key, want := range stringChecks {
		got, _ := doc[key].(string)
		if got != want {
			t.Errorf("%s=%q want %q", key, got, want)
		}
	}

	// Embedder-supplied locale list — JSON array of strings.
	locales, ok := doc["ui_locales_supported"].([]any)
	if !ok {
		t.Fatalf("ui_locales_supported missing or not an array: %T (%v)",
			doc["ui_locales_supported"], doc["ui_locales_supported"])
	}
	if len(locales) != len(wantLocales) {
		t.Fatalf("ui_locales_supported len=%d want %d (%v)",
			len(locales), len(wantLocales), locales)
	}
	for i, want := range wantLocales {
		if locales[i] != want {
			t.Errorf("ui_locales_supported[%d]=%v want %q", i, locales[i], want)
		}
	}
}

// TestScenario_DIS_030_IssParameterSupportedWhenIssFeatureOn verifies
// that when the issuer-identification feature is enabled (the default),
// the discovery document advertises
// `authorization_response_iss_parameter_supported: true`. RPs key off
// this flag to know they can/should validate the redirect-level `iss`
// parameter.
//
// Spec: RFC 9207 §3 (discovery field). Cross-ref:
// issuer_identification#ISS-001.
func TestScenario_DIS_030_IssParameterSupportedWhenIssFeatureOn(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t)

	_, _, doc := fetchDiscovery(t, p.Server.URL)
	got, ok := doc["authorization_response_iss_parameter_supported"]
	if !ok {
		t.Fatalf("authorization_response_iss_parameter_supported missing; iss feature is on by default")
	}
	b, isBool := got.(bool)
	if !isBool || !b {
		t.Errorf("authorization_response_iss_parameter_supported=%v want true", got)
	}
}

// TestScenario_DIS_031_EncryptionMetadataAdvertisedWhenFeatureOn is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_031_EncryptionMetadataAdvertisedWhenFeatureOn(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-031 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_032_JARMMetadataAdvertisedWhenFeatureOn verifies
// that when the JARM feature is enabled, the discovery document
// advertises `authorization_signing_alg_values_supported` (so RPs can
// pin a verification alg) and that `response_modes_supported` includes
// the JARM modes `jwt`, `query.jwt`, `fragment.jwt`, and
// `form_post.jwt`. The encryption-side fields
// (`authorization_encryption_*`) ride on the same JARM gate and are
// asserted by JARM-001.
//
// Spec: JARM (OpenID Foundation FAPI 2.0).
func TestScenario_DIS_032_JARMMetadataAdvertisedWhenFeatureOn(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t, testkit.WithOptions(op.WithFeature(feature.JARM)))

	_, _, doc := fetchDiscovery(t, p.Server.URL)

	algs, _ := doc["authorization_signing_alg_values_supported"].([]any)
	if len(algs) == 0 {
		t.Fatalf("authorization_signing_alg_values_supported missing/empty: %v",
			doc["authorization_signing_alg_values_supported"])
	}

	modes, _ := doc["response_modes_supported"].([]any)
	if len(modes) == 0 {
		t.Fatalf("response_modes_supported missing/empty: %v", doc["response_modes_supported"])
	}
	want := map[string]bool{
		"jwt":           false,
		"query.jwt":     false,
		"fragment.jwt":  false,
		"form_post.jwt": false,
	}
	for _, raw := range modes {
		mode, _ := raw.(string)
		if _, ok := want[mode]; ok {
			want[mode] = true
		}
	}
	for mode, present := range want {
		if !present {
			t.Errorf("response_modes_supported=%v must include JARM mode %q", modes, mode)
		}
	}
}

// TestScenario_DIS_033_WebMessageResponseModeAdvertisedWhenOn is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_033_WebMessageResponseModeAdvertisedWhenOn(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-033 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_034_DeviceAuthorizationEndpointWhenDeviceOn verifies
// that enabling the device-authorization grant makes the discovery
// document advertise `device_authorization_endpoint`, and that leaving
// it off omits the field. A device has no other way to learn the URL it
// must post to, so advertising it unconditionally would point every
// device at an endpoint the OP does not mount.
//
// Spec: RFC 8628 §4 (device authorization grant metadata).
func TestScenario_DIS_034_DeviceAuthorizationEndpointWhenDeviceOn(t *testing.T) {
	t.Parallel()

	on := testkit.NewProvider(t, testkit.WithOptions(op.WithDeviceCodeGrant(op.DeviceCodeGrant{})))
	_, _, doc := fetchDiscovery(t, on.Server.URL)

	deviceURL, ok := doc["device_authorization_endpoint"].(string)
	if !ok || deviceURL == "" {
		t.Fatalf("device_authorization_endpoint missing/empty with the grant on: %v",
			doc["device_authorization_endpoint"])
	}
	// RFC 8414 §2 requires the metadata values to be absolute URLs, so
	// a relative path would leave the device with nothing to resolve
	// against.
	if !strings.HasPrefix(deviceURL, "http://") && !strings.HasPrefix(deviceURL, "https://") {
		t.Errorf("device_authorization_endpoint=%q must be an absolute URL", deviceURL)
	}
	if !strings.Contains(deviceURL, "/device_authorization") {
		t.Errorf("device_authorization_endpoint=%q must reference the device-authorization path", deviceURL)
	}
	// The advertised grant set has to agree with the advertised
	// endpoint; a device that trusts one and not the other stalls.
	if !containsString(doc["grant_types_supported"], "urn:ietf:params:oauth:grant-type:device_code") {
		t.Errorf("grant_types_supported=%v must include the device_code grant", doc["grant_types_supported"])
	}

	off := testkit.NewProvider(t)
	_, _, offDoc := fetchDiscovery(t, off.Server.URL)
	if v, present := offDoc["device_authorization_endpoint"]; present {
		t.Errorf("device_authorization_endpoint=%v advertised with the grant off", v)
	}
}

// containsString reports whether a decoded JSON array holds want.
func containsString(v any, want string) bool {
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range arr {
		if s, ok := item.(string); ok && s == want {
			return true
		}
	}
	return false
}

// TestScenario_DIS_035_PAREndpointAdvertisedWhenPAROn verifies that
// when the PAR feature (RFC 9126) is enabled, the discovery document
// advertises `pushed_authorization_request_endpoint` and exposes
// `require_pushed_authorization_requests` as a boolean. RPs key off
// these fields to discover the PAR URL and to learn whether direct
// /authorize calls are still permitted.
//
// Spec: RFC 9126 §5 (discovery metadata).
func TestScenario_DIS_035_PAREndpointAdvertisedWhenPAROn(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t, testkit.WithOptions(op.WithFeature(feature.PAR)))

	_, _, doc := fetchDiscovery(t, p.Server.URL)

	parURL, ok := doc["pushed_authorization_request_endpoint"].(string)
	if !ok || parURL == "" {
		t.Fatalf("pushed_authorization_request_endpoint missing/empty: %v",
			doc["pushed_authorization_request_endpoint"])
	}
	if !strings.HasSuffix(parURL, "/par") && !strings.Contains(parURL, "/par") {
		t.Errorf("pushed_authorization_request_endpoint=%q must reference a /par path", parURL)
	}
	// RFC 9126 §5 lists require_pushed_authorization_requests as an
	// OPTIONAL boolean defaulting to false. When advertised it MUST be
	// a JSON boolean; absence is equivalent to false.
	if require, present := doc["require_pushed_authorization_requests"]; present {
		if _, isBool := require.(bool); !isBool {
			t.Errorf("require_pushed_authorization_requests=%v must be boolean", require)
		}
	}
}

// TestScenario_DIS_036_RequestObjectMetadataConsistent pins the
// JAR-related discovery fields to feature.JAR enablement. With JAR
// off, the OP MUST advertise request_parameter_supported=false and
// request_uri_parameter_supported=false; the
// request_object_signing_alg_values_supported and
// require_request_uri_registration fields are omitted entirely
// because there is no request-object verification chain to advertise.
// With JAR on, both *_supported booleans flip to true, the OP
// advertises a non-empty request_object_signing_alg_values_supported
// (RFC 9101 §10.1), and require_request_uri_registration=true
// reflects the FAPI 2.0 Message Signing posture that every
// request_uri MUST be preregistered.
//
// Spec: RFC 9101 §10.1 / OIDC Core §16.2.
func TestScenario_DIS_036_RequestObjectMetadataConsistent(t *testing.T) {
	t.Parallel()

	t.Run("JAR off", func(t *testing.T) {
		t.Parallel()
		p := testkit.NewProvider(t)
		_, _, doc := fetchDiscovery(t, p.Server.URL)

		if got, _ := doc["request_parameter_supported"].(bool); got {
			t.Errorf("request_parameter_supported=%v want false (JAR off)", got)
		}
		if got, _ := doc["request_uri_parameter_supported"].(bool); got {
			t.Errorf("request_uri_parameter_supported=%v want false (JAR off)", got)
		}
		if _, present := doc["request_object_signing_alg_values_supported"]; present {
			t.Errorf("request_object_signing_alg_values_supported must be omitted when JAR is off; doc[%q]=%v",
				"request_object_signing_alg_values_supported",
				doc["request_object_signing_alg_values_supported"])
		}
		if _, present := doc["require_request_uri_registration"]; present {
			t.Errorf("require_request_uri_registration must be omitted when JAR is off; doc[%q]=%v",
				"require_request_uri_registration",
				doc["require_request_uri_registration"])
		}
	})

	t.Run("JAR on", func(t *testing.T) {
		t.Parallel()
		p := testkit.NewProvider(t, testkit.WithOptions(op.WithFeature(feature.JAR)))
		_, _, doc := fetchDiscovery(t, p.Server.URL)

		reqParam, ok := doc["request_parameter_supported"].(bool)
		if !ok || !reqParam {
			t.Errorf("request_parameter_supported=%v want true (JAR on)", doc["request_parameter_supported"])
		}
		reqURI, ok := doc["request_uri_parameter_supported"].(bool)
		if !ok || !reqURI {
			t.Errorf("request_uri_parameter_supported=%v want true (JAR on)", doc["request_uri_parameter_supported"])
		}
		reqReg, ok := doc["require_request_uri_registration"].(bool)
		if !ok || !reqReg {
			t.Errorf("require_request_uri_registration=%v want true (JAR on, FAPI 2.0 Message Signing posture)",
				doc["require_request_uri_registration"])
		}
		algs, _ := doc["request_object_signing_alg_values_supported"].([]any)
		if len(algs) == 0 {
			t.Errorf("request_object_signing_alg_values_supported missing/empty when JAR is on: %v",
				doc["request_object_signing_alg_values_supported"])
		}
	})
}

// withoutLogin serves an OP that has no login flow, which the grants other
// than authorization_code do not need.
func withoutLogin(t *testing.T, extra ...op.Option) string {
	t.Helper()
	return withoutLoginOver(t, inmem.New(), extra...)
}

// withoutLoginOver is withoutLogin for a store that already has records.
func withoutLoginOver(t *testing.T, st *inmem.Store, extra ...op.Option) string {
	t.Helper()
	provider, err := op.New(append([]op.Option{
		op.WithIssuer(testkit.DefaultIssuer),
		op.WithStore(st),
		op.WithUserStore(st.Users()),
		op.WithKeyset(op.Keyset{testkit.NewSigningKey(t, "sig")}),
		op.WithCookieKeys(testkit.NewCookieKey(t)),
	}, extra...)...)
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	server := httptest.NewServer(provider)
	t.Cleanup(server.Close)
	return server.URL
}

// TestScenario_DIS_037_NoAuthorizeMembersWithoutTheGrant checks the document
// of OPs whose grants use no authorization endpoint.
//
// Spec: RFC 8414 §2 / OIDC Discovery §3.
func TestScenario_DIS_037_NoAuthorizeMembersWithoutTheGrant(t *testing.T) {
	t.Parallel()

	ciba := op.WithCIBAGrant(op.CIBAGrant{HintResolver: op.HintResolverFunc(
		func(context.Context, op.HintKind, string) (string, error) { return "alice", nil },
	)})
	for name, tc := range map[string]struct {
		opts           []op.Option
		requestObjects bool
		openID         bool
	}{
		"client_credentials": {opts: []op.Option{op.WithGrants(grant.ClientCredentials)}},
		"device_code":        {opts: []op.Option{op.WithGrants(grant.DeviceCode)}, openID: true},
		"ciba":               {opts: []op.Option{op.WithGrants(grant.CIBA), ciba}, requestObjects: true, openID: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, doc := fetchDiscovery(t, withoutLogin(t, append(tc.opts, op.WithFeature(feature.JAR))...))
			for _, member := range []string{
				"authorization_endpoint", "response_modes_supported", "code_challenge_methods_supported",
				"prompt_values_supported", "claims_parameter_supported",
				"authorization_response_iss_parameter_supported",
				"require_request_uri_registration", "require_signed_request_object",
				"ui_locales_supported",
			} {
				if got, present := doc[member]; present {
					t.Errorf("%s = %v, want it absent", member, got)
				}
			}
			if types, ok := doc["response_types_supported"].([]any); !ok || len(types) != 0 {
				t.Errorf("response_types_supported = %v, want []", doc["response_types_supported"])
			}
			for member, want := range map[string]bool{
				"request_parameter_supported":     tc.requestObjects,
				"request_uri_parameter_supported": false,
			} {
				if doc[member] != want {
					t.Errorf("%s = %v, want %t", member, doc[member], want)
				}
			}
			for member, want := range map[string]bool{
				"request_object_signing_alg_values_supported": tc.requestObjects,
				"userinfo_endpoint":                           tc.openID,
				"userinfo_signing_alg_values_supported":       tc.openID,
				"id_token_encryption_alg_values_supported":    tc.openID,
				"userinfo_encryption_alg_values_supported":    tc.openID,
			} {
				if got, present := doc[member]; present != want {
					t.Errorf("%s = %v (present %t), want present %t", member, got, present, want)
				}
			}
		})
	}
}

// TestScenario_DIS_038_RegistrationEndpointNeedsAnAdmissibleGrant checks that
// an OP no client can register with keeps the endpoint out of the document and
// still answers the management requests.
//
// Spec: RFC 8414 §2 / RFC 7591 §3.
func TestScenario_DIS_038_RegistrationEndpointNeedsAnAdmissibleGrant(t *testing.T) {
	t.Parallel()

	base := withoutLogin(t, op.WithGrants(grant.ClientCredentials), op.WithDynamicRegistration(op.DynamicRegistration{}))
	_, _, doc := fetchDiscovery(t, base)
	for _, member := range []string{"registration_endpoint", "registration_endpoint_auth_methods_supported"} {
		if got, present := doc[member]; present {
			t.Errorf("%s = %v, want it absent", member, got)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/oidc/register/some-client", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /register/{client_id} without a token = %d, want 401 from the mounted endpoint", resp.StatusCode)
	}
}

// TestScenario_DIS_039_UserInfoRefusesTokensWithoutAnEndUserGrant measures why
// DIS-037 leaves userinfo_endpoint out for these two grants.
//
// Spec: OIDC Core §5.3 / RFC 6749 §4.4 / RFC 7523 §2.1.
func TestScenario_DIS_039_UserInfoRefusesTokensWithoutAnEndUserGrant(t *testing.T) {
	t.Parallel()

	t.Run("client_credentials", func(t *testing.T) {
		t.Parallel()
		secret, hash, err := op.NewClientSecret()
		if err != nil {
			t.Fatalf("NewClientSecret: %v", err)
		}
		tk := testkit.NewProvider(t, testkit.WithOptions(scenariokit.WithClientCredentials()))
		tk.RegisterClient(t, testkit.ClientFixture{
			ID: "rp-dis-039", SecretHash: hash, Scopes: []string{"openid", "api"},
			TokenEndpointAuthMethod: "client_secret_basic", GrantTypes: []string{"client_credentials"},
		})
		token := func(scope string) (int, map[string]any) {
			form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tk.Issuer+"/oidc/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("rp-dis-039", secret)
			rec := httptest.NewRecorder()
			tk.OP.ServeHTTP(rec, req)
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode %q: %v", rec.Body, err)
			}
			return rec.Code, body
		}
		if status, body := token("openid"); status != http.StatusBadRequest || body["error"] != "invalid_scope" {
			t.Errorf("scope openid: status = %d, body = %v; want 400 invalid_scope", status, body)
		}
		status, body := token("api")
		if status != http.StatusOK {
			t.Fatalf("scope api: status = %d, body = %v; want 200", status, body)
		}
		userInfoRefuses(t, tk, body["access_token"])
	})

	t.Run("jwt-bearer", func(t *testing.T) {
		t.Parallel()
		f := newJBGFixture(t, jbgConfig{})
		assertion := f.sign(t, f.plainClaims("alice"), "")
		f.expectError(t, f.post(t, jbgReq{assertion: assertion, extra: url.Values{"scope": {"openid"}}}),
			http.StatusBadRequest, "invalid_scope", "scope")
		resp := f.post(t, jbgReq{assertion: assertion})
		f.expectOK(t, resp)
		userInfoRefuses(t, f.tk, resp.body["access_token"])
	})
}

// userInfoRefuses presents an access token the OP has just issued.
func userInfoRefuses(t *testing.T, tk *testkit.Provider, token any) {
	t.Helper()
	at, _ := token.(string)
	if at == "" {
		t.Fatal("no access token to present")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tk.Issuer+"/oidc/userinfo", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+at)
	rec := httptest.NewRecorder()
	tk.OP.ServeHTTP(rec, req)
	if challenge := rec.Header().Get("WWW-Authenticate"); rec.Code != http.StatusUnauthorized || !strings.Contains(challenge, `error="invalid_token"`) {
		t.Errorf("/userinfo = %d, WWW-Authenticate = %q; want 401 invalid_token", rec.Code, challenge)
	}
}

// TestScenario_DIS_040_DiscoveryEndpointsAreCORSOpen verifies that
// the well-known discovery endpoint is CORS-open: a GET from any
// Origin receives Access-Control-Allow-Origin (echoed or "*") with
// Vary: Origin, and a preflight OPTIONS allows GET. The OP MUST
// expose the document to any RP regardless of allowlist
// configuration, because RPs and library tooling fetch it before any
// trust relationship has been established. The cors_test.go
// COR-001 / COR-002 rows pin the same surface; this row reasserts it
// from the discovery feature so a regression in the discovery mount
// is caught on the discovery side too.
//
// Spec: OIDC Discovery §5 / Fetch CORS.
func TestScenario_DIS_040_DiscoveryEndpointsAreCORSOpen(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t)
	const probeOrigin = "https://random.invalid"

	// Actual GET: response must echo (or wildcard) the Origin and
	// stamp Vary: Origin so a shared cache cannot conflate origins.
	getStatus, getHeaders := corsRequestFrom(t, http.MethodGet,
		p.Server.URL+wellKnownOIDC, probeOrigin, http.MethodGet)
	if getStatus != http.StatusOK {
		t.Fatalf("GET status=%d want 200", getStatus)
	}
	allow := getHeaders.Get("Access-Control-Allow-Origin")
	if allow != probeOrigin && allow != "*" {
		t.Errorf("GET Access-Control-Allow-Origin=%q want %q or *", allow, probeOrigin)
	}
	if vary := getHeaders.Get("Vary"); !strings.Contains(vary, "Origin") {
		t.Errorf("GET Vary=%q must include Origin", vary)
	}

	// Preflight OPTIONS: must succeed and advertise GET.
	optStatus, optHeaders := corsRequestFrom(t, http.MethodOptions,
		p.Server.URL+wellKnownOIDC, probeOrigin, http.MethodGet)
	if optStatus != http.StatusNoContent && optStatus != http.StatusOK {
		t.Fatalf("preflight status=%d want 204 or 200", optStatus)
	}
	if methods := optHeaders.Get("Access-Control-Allow-Methods"); !strings.Contains(methods, http.MethodGet) {
		t.Errorf("preflight Access-Control-Allow-Methods=%q must allow GET", methods)
	}
	if optHeaders.Get("Access-Control-Allow-Origin") == "" {
		t.Errorf("preflight missing Access-Control-Allow-Origin")
	}
}

// TestScenario_DIS_041_OAuthMirrorMatchesOIDCConfig is OOS — see catalog out_of_scope_reason.
func TestScenario_DIS_041_OAuthMirrorMatchesOIDCConfig(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DIS-041 (see catalog out_of_scope_reason)")
}

// TestScenario_DIS_042_AdvertisedEndpointsAreRouted checks that every
// absolute URL the discovery document advertises reaches a handler.
//
// The rest of this file asserts that a metadata field is present and
// looks plausible. That is a weaker claim than an RP relies on: an RP
// reads the document once and addresses every later request to the URLs
// it found there, so a field advertising a path the router never bound
// is indistinguishable from a correct document until the first real
// request 404s. The provider below turns on every feature that adds an
// *_endpoint / jwks_uri field, or an mtls_endpoint_aliases entry, so the
// conditional advertisements are covered too — not just the four the
// device/PAR/JAR/JARM set happens to leave on by default.
//
// A handler that then rejects the request — 400, 401, 405 — is a pass:
// the claim under test is that the route exists, not that a bare GET
// satisfies it. Only the router's not-found path is a failure.
//
// Spec: RFC 8414 §2 / OIDC Discovery §3.
func TestScenario_DIS_042_AdvertisedEndpointsAreRouted(t *testing.T) {
	t.Parallel()

	// RFC 8705 §5 aliases repeat the canonical paths under a hostname
	// that requires client-certificate authentication; the alias values
	// only need to resolve to the same router the top-level fields do,
	// so the probe below (which replays the path, not the host) reaches
	// the same handlers either way.
	//nolint:gosec // G101 false positive: RFC 8705 §5 metadata key names, not credentials.
	mtlsAliases := map[string]string{
		"token_endpoint":                        "https://mtls.op.testkit.invalid/oidc/token",
		"introspection_endpoint":                "https://mtls.op.testkit.invalid/oidc/introspect",
		"revocation_endpoint":                   "https://mtls.op.testkit.invalid/oidc/revoke",
		"userinfo_endpoint":                     "https://mtls.op.testkit.invalid/oidc/userinfo",
		"registration_endpoint":                 "https://mtls.op.testkit.invalid/oidc/register",
		"device_authorization_endpoint":         "https://mtls.op.testkit.invalid/oidc/device_authorization",
		"pushed_authorization_request_endpoint": "https://mtls.op.testkit.invalid/oidc/par",
		"backchannel_authentication_endpoint":   "https://mtls.op.testkit.invalid/oidc/bc-authorize",
	}

	p := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
		op.WithFeature(feature.PAR),
		op.WithFeature(feature.JAR),
		op.WithFeature(feature.JARM),
		op.WithFeature(feature.Introspect),
		op.WithFeature(feature.Revoke),
		op.WithFeature(feature.MTLS),
		op.WithDynamicRegistration(op.DynamicRegistration{}),
		op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
		op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{
			op.GrantActionCreate, op.GrantActionQuery, op.GrantActionRevoke,
		}}),
		op.WithDiscoveryMetadata(op.DiscoveryMetadata{
			MTLSEndpointAliases: mtlsAliases,
		}),
	))
	_, _, doc := fetchDiscovery(t, p.Server.URL)

	advertised := advertisedURLs(t, doc)
	// authorization, end_session, token, userinfo, jwks_uri,
	// introspection, revocation, registration, device_authorization,
	// pushed_authorization_request, backchannel_authentication,
	// grant_management (12 top-level fields) plus one mtls_endpoint_aliases
	// entry per aliased endpoint above (8).
	const topLevelEndpoints = 12
	wantEndpoints := topLevelEndpoints + len(mtlsAliases)
	if len(advertised) != wantEndpoints {
		t.Fatalf("discovery advertised %d absolute URLs, want exactly %d: %v", len(advertised), wantEndpoints, advertised)
	}

	probed := 0
	for _, field := range sortedKeys(advertised) {
		raw := advertised[field]
		// The document advertises absolute URLs under the configured
		// Issuer Identifier, which does not resolve in a test process.
		// Probing the advertised host would therefore fail DNS on every
		// field and prove nothing, so the path is replayed against the
		// server actually under test — the router is the subject here,
		// not name resolution.
		target, err := url.Parse(raw)
		if err != nil {
			t.Errorf("%s=%q is not a usable URL: %v", field, raw, err)
			continue
		}
		path := target.EscapedPath()
		if field == "grant_management_endpoint" {
			// mountGrantManagementEndpoint (op_router.go) registers only
			// "{endpoint}/{grant_id}" — GET / DELETE act on one grant,
			// and the draft defines no request against the bare
			// collection path — so the base path alone is never a route
			// by design and needs a placeholder id to reach the handler.
			path += "/probe-grant-id"
		}
		probe := p.Server.URL + path
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, probe, http.NoBody)
		if err != nil {
			t.Errorf("%s: cannot probe %q: %v", field, probe, err)
			continue
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Errorf("%s advertised as %q: %v", field, raw, err)
			continue
		}
		status := resp.StatusCode
		resp.Body.Close()
		probed++
		if status == http.StatusNotFound {
			t.Errorf("%s=%q is advertised but the router serves no such route (404 at %s); "+
				"an RP that believes the document fails at its first request", field, raw, path)
		}
	}
	// Without this the test passes by probing nothing, which is how a
	// gate reports success over an empty set.
	if probed != len(advertised) {
		t.Errorf("probed %d of %d advertised endpoints; every one must be reached "+
			"or the pass says nothing", probed, len(advertised))
	}
}

// advertisedURLs collects every discovery field whose value is an
// absolute URL the OP is claiming to serve: the *_endpoint family, plus
// jwks_uri, plus every entry of the mtls_endpoint_aliases object
// (RFC 8705 §5), flattened under a "mtls_endpoint_aliases." prefix so a
// failure names the specific alias that is unrouted. Informational URLs
// that deliberately point at documentation rather than at a protocol
// route are excluded by name.
func advertisedURLs(tb testing.TB, doc map[string]any) map[string]string {
	tb.Helper()
	informational := map[string]bool{
		"service_documentation": true,
		"op_policy_uri":         true,
		"op_tos_uri":            true,
	}
	out := map[string]string{}
	for key, value := range doc {
		switch {
		case informational[key]:
			continue
		case key == "mtls_endpoint_aliases":
			aliases, ok := value.(map[string]any)
			if !ok {
				tb.Errorf("mtls_endpoint_aliases is %v, which is not an object", value)
				continue
			}
			for aliasKey, aliasValue := range aliases {
				addAdvertisedURL(tb, out, "mtls_endpoint_aliases."+aliasKey, aliasValue)
			}
		case strings.HasSuffix(key, "_endpoint") || key == "jwks_uri":
			addAdvertisedURL(tb, out, key, value)
		}
	}
	return out
}

// addAdvertisedURL validates that value is a non-empty absolute http(s)
// URL and, if so, records it under field.
func addAdvertisedURL(tb testing.TB, out map[string]string, field string, value any) {
	tb.Helper()
	raw, ok := value.(string)
	if !ok || raw == "" {
		tb.Errorf("%s is advertised as %v, which is not a URL", field, value)
		return
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		tb.Errorf("%s=%q must be an absolute URL (RFC 8414 §2)", field, raw)
		return
	}
	out[field] = raw
}

// sortedKeys orders a map's keys so a failure names the same field
// first on every run.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
