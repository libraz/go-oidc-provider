package authorize_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/pkce"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/op/store"
)

// canonicalChallenge returns the S256 challenge for a fixed verifier so
// every test that needs a "good" PKCE challenge gets the same one.
func canonicalChallenge() string {
	verifier := strings.Repeat("a", 64)
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// goodClient returns a *store.Client with the redirect, scopes, and grant
// shape used across the table tests. Tests that need to deviate clone this
// value rather than mutating the shared one.
func goodClient() *store.Client {
	return &store.Client{
		ID:           "client-1",
		RedirectURIs: []string{"https://rp.example.com/cb"},
		Scopes:       []string{"openid", "profile", "email"},
		ResponseTypes: []string{
			"code",
		},
		GrantTypes: []string{"authorization_code", "refresh_token"},
	}
}

// goodValues returns the canonical "everything present and correct" set of
// authorization request parameters. Table tests mutate the returned copy
// before invoking the parser so each row is independent.
func goodValues() url.Values {
	return url.Values{
		"client_id":             {"client-1"},
		"response_type":         {"code"},
		"redirect_uri":          {"https://rp.example.com/cb"},
		"scope":                 {"openid profile"},
		"state":                 {"state-abc"},
		"nonce":                 {"n-0S6_WzA2Mj"},
		"code_challenge":        {canonicalChallenge()},
		"code_challenge_method": {pkce.Method},
	}
}

func TestParseRequest_HappyGET(t *testing.T) {
	t.Parallel()

	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize?"+goodValues().Encode(), nil)
	req, err := authorize.ParseRequest(r)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true}); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestParseRequest_HappyPOST(t *testing.T) {
	t.Parallel()

	body := goodValues().Encode()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/authorize", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	req, err := authorize.ParseRequest(r)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true}); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// TestValidate_SentinelTable enumerates every sentinel error declared in
// the package and confirms (a) the trigger value produces it, and (b)
// IsRedirectSafe returns the documented answer.
func TestValidate_SentinelTable(t *testing.T) {
	t.Parallel()

	sharedPolicy := authorize.Policy{
		PKCERequired:         true,
		NonceRequired:        true,
		StateOrNonceRequired: true,
	}
	// createPolicy is sharedPolicy on an OP whose LoginFlow declares a
	// Registration step.
	createPolicy := sharedPolicy
	createPolicy.PromptCreate = true

	cases := []struct {
		name           string
		mutate         func(url.Values)
		want           error
		wantRedirectOK bool
		// policy overrides sharedPolicy when non-zero.
		policy authorize.Policy
	}{
		{
			name:   "missing_client_id",
			mutate: func(v url.Values) { v.Del("client_id") },
			want:   authorize.ErrClientIDRequired,
		},
		{
			name:   "missing_redirect_uri",
			mutate: func(v url.Values) { v.Del("redirect_uri") },
			want:   authorize.ErrRedirectURIRequired,
		},
		{
			name:   "redirect_uri_not_registered",
			mutate: func(v url.Values) { v.Set("redirect_uri", "https://evil.example.com/cb") },
			want:   authorize.ErrRedirectURIInvalid,
		},
		{
			name:           "response_type_not_code",
			mutate:         func(v url.Values) { v.Set("response_type", "token") },
			want:           authorize.ErrResponseTypeUnsupported,
			wantRedirectOK: true,
		},
		{
			name:           "missing_state_and_nonce",
			mutate:         func(v url.Values) { v.Del("state"); v.Del("nonce") },
			want:           authorize.ErrStateRequired,
			wantRedirectOK: true,
		},
		{
			name:           "missing_openid_scope",
			mutate:         func(v url.Values) { v.Set("scope", "profile email") },
			want:           authorize.ErrScopeMissingOpenID,
			wantRedirectOK: true,
		},
		{
			name:           "scope_not_permitted",
			mutate:         func(v url.Values) { v.Set("scope", "openid admin") },
			want:           authorize.ErrScopeNotPermitted,
			wantRedirectOK: true,
		},
		{
			name:           "missing_nonce",
			mutate:         func(v url.Values) { v.Del("nonce") },
			want:           authorize.ErrNonceRequired,
			wantRedirectOK: true,
		},
		{
			name:           "missing_code_challenge",
			mutate:         func(v url.Values) { v.Del("code_challenge") },
			want:           authorize.ErrPKCERequired,
			wantRedirectOK: true,
		},
		{
			name:           "method_plain",
			mutate:         func(v url.Values) { v.Set("code_challenge_method", "plain") },
			want:           authorize.ErrPKCEMethodUnsupported,
			wantRedirectOK: true,
		},
		{
			name:           "missing_code_challenge_method",
			mutate:         func(v url.Values) { v.Del("code_challenge_method") },
			want:           authorize.ErrPKCEMethodUnsupported,
			wantRedirectOK: true,
		},
		{
			name:           "challenge_format",
			mutate:         func(v url.Values) { v.Set("code_challenge", "tooshort") },
			want:           authorize.ErrPKCEFormat,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_invalid",
			mutate:         func(v url.Values) { v.Set("prompt", "login banana") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_conflict",
			mutate:         func(v url.Values) { v.Set("prompt", "none login") },
			want:           authorize.ErrPromptConflict,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "create") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_create_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "create create") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_none_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "create none") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_none_create_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "none create") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_login_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "create login") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_login_create_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "login create") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_uppercase_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "CREATE") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_tab_login_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "create\tlogin") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
		},
		{
			name:           "prompt_create_non_ascii_registration_off",
			mutate:         func(v url.Values) { v.Set("prompt", "cr\u00e9ate") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
		},
		{
			name:   "prompt_create_registration_on",
			mutate: func(v url.Values) { v.Set("prompt", "create") },
			want:   nil,
			policy: createPolicy,
		},
		{
			name:   "prompt_create_create_registration_on",
			mutate: func(v url.Values) { v.Set("prompt", "create create") },
			want:   nil,
			policy: createPolicy,
		},
		{
			name:           "prompt_create_none_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "create none") },
			want:           authorize.ErrPromptConflict,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_none_create_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "none create") },
			want:           authorize.ErrPromptConflict,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_create_login_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "create login") },
			want:           authorize.ErrPromptCreateConflict,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_login_create_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "login create") },
			want:           authorize.ErrPromptCreateConflict,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_create_consent_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "create consent") },
			want:           authorize.ErrPromptCreateConflict,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_select_account_create_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "select_account create") },
			want:           authorize.ErrPromptCreateConflict,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_create_uppercase_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "CREATE") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_create_tab_login_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "create\tlogin") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			name:           "prompt_create_non_ascii_registration_on",
			mutate:         func(v url.Values) { v.Set("prompt", "cr\u00e9ate") },
			want:           authorize.ErrPromptInvalid,
			wantRedirectOK: true,
			policy:         createPolicy,
		},
		{
			// Parse-time: no client has been looked up, so the
			// rejection cannot take the redirect channel.
			name:   "max_age_negative",
			mutate: func(v url.Values) { v.Set("max_age", "-1") },
			want:   authorize.ErrMaxAgeInvalid,
		},
		{
			name:   "max_age_non_integer",
			mutate: func(v url.Values) { v.Set("max_age", "abc") },
			want:   authorize.ErrMaxAgeInvalid,
		},
		{
			name:           "max_age_not_text",
			mutate:         func(v url.Values) { v.Set("max_age", "1\n") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
		},
		{
			name:           "response_type_not_text",
			mutate:         func(v url.Values) { v.Set("response_type", "code\nid_token") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
		},
		{
			name:           "scope_not_text",
			mutate:         func(v url.Values) { v.Set("scope", "openid\x00") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
		},
		{
			name:           "claims_not_text",
			mutate:         func(v url.Values) { v.Set("claims", "{\"id_token\":{\"a\xff\":null}}") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
		},
		{
			name:           "resource_not_text",
			mutate:         func(v url.Values) { v.Set("resource", "https://\xff.example.com") },
			want:           authorize.ErrParameterMalformed,
			wantRedirectOK: true,
		},
		{
			name:           "resource_not_absolute",
			mutate:         func(v url.Values) { v.Set("resource", "api") },
			want:           authorize.ErrResourceInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "resource_has_fragment",
			mutate:         func(v url.Values) { v.Set("resource", "https://api.example.com#frag") },
			want:           authorize.ErrResourceInvalid,
			wantRedirectOK: true,
		},
		{
			name:           "resource_not_allowed",
			mutate:         func(v url.Values) { v.Set("resource", "https://api.example.com") },
			want:           authorize.ErrResourceNotAllowed,
			wantRedirectOK: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			values := goodValues()
			tc.mutate(values)

			req, parseErr := authorize.ParseValues(values)
			var gotErr error
			switch {
			case parseErr != nil:
				gotErr = parseErr
			default:
				policy := sharedPolicy
				if tc.policy != (authorize.Policy{}) {
					policy = tc.policy
				}
				gotErr = req.Validate(goodClient(), nil, policy)
			}
			if !errors.Is(gotErr, tc.want) {
				t.Fatalf("err=%v want %v", gotErr, tc.want)
			}
			if got := authorize.IsRedirectSafe(gotErr); got != tc.wantRedirectOK {
				t.Errorf("IsRedirectSafe(%v) = %v want %v", gotErr, got, tc.wantRedirectOK)
			}
		})
	}
}

// TestRequest_Validate_RejectsImplicitAndHybridResponseTypes pins the
// "code-only" stance documented in [Request.validateResponseType]:
// every implicit / hybrid response_type combination MUST be rejected.
//
// Tracks: CVE-2024-10318 (NGINX OIDC reference module, late 2024) —
// ID-token nonce was not validated, allowing session-fixation /
// ID-token-replay against any RP that accepted an attacker-supplied
// fresh-looking token. CVE-2026-7571 (another OP) is the sibling class:
// client-state manipulation bypassed the disabled implicit-flow
// control and exposed access tokens on front-channel / log surfaces.
// The structural defence here is one layer further out: an OP that
// never issues an ID or access token outside the
// /token endpoint (i.e. only response_type=code) eliminates the
// front-channel nonce-binding and token-disclosure surface entirely.
// This test pins that surface to "closed".
//
// Also tracks: OIDC Core 1.0 §15.5.2 / OAuth 2.0 Security BCP
// (RFC 9700) §2.1.2 which DEPRECATE the implicit and hybrid flows
// for new deployments.
//
// Also tracks: CVE-2026-105119 (OpenAM — PKCE was enforced only for
// response_type=code, so a hybrid-flow code redeemed with any verifier).
// With hybrid refused, every issued code passes the PKCE check.
func TestRequest_Validate_RejectsImplicitAndHybridResponseTypes(t *testing.T) {
	t.Parallel()

	forbidden := []string{
		"token",               // OAuth implicit (legacy).
		"id_token",            // OIDC implicit.
		"id_token token",      // OIDC implicit + access token.
		"code id_token",       // OIDC hybrid.
		"code token",          // OIDC hybrid (access token via fragment).
		"code id_token token", // OIDC hybrid (everything via fragment).
		"none",                // OIDC §3.1.2.1 "none" — used by some session checks; the OP does not advertise.
		"",                    // Empty: parser SHOULD reject.
		"CODE",                // Case-variant: response_type is case-sensitive per RFC 6749 §3.1.1.
		"Code",                // Case-variant.
		"id_token  token",     // Doubled-space typo.
	}
	for _, rt := range forbidden {
		t.Run("rt="+rt, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			values.Set("response_type", rt)
			req, parseErr := authorize.ParseValues(values)
			var gotErr error
			if parseErr != nil {
				gotErr = parseErr
			} else {
				gotErr = req.Validate(goodClient(), nil, authorize.Policy{
					PKCERequired:         true,
					NonceRequired:        true,
					StateOrNonceRequired: true,
				})
			}
			if gotErr == nil {
				t.Fatalf("response_type=%q: Validate accepted", rt)
			}
			if !errors.Is(gotErr, authorize.ErrResponseTypeUnsupported) {
				t.Fatalf("response_type=%q: err=%v want ErrResponseTypeUnsupported", rt, gotErr)
			}
		})
	}
}

func TestRequest_Validate_AllowsRegisteredResource(t *testing.T) {
	t.Parallel()

	values := goodValues()
	values.Set("resource", "https://api.example.com")
	client := goodClient()
	client.Resources = []string{"https://api.example.com"}

	req, err := authorize.ParseValues(values)
	if err != nil {
		t.Fatalf("ParseValues: %v", err)
	}
	if err := req.Validate(client, nil, authorize.Policy{PKCERequired: true}); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// TestRequest_Validate_ResourceCanonicalisation pins the system-wide
// canonicalisation policy at the authorize endpoint: a request whose
// resource value differs from the registered allowlist entry only by
// non-canonical shape (mixed-case host, trailing slash, default port)
// MUST still match. After Validate the [authorize.Request.Resource]
// field carries the canonical form so downstream code paths (the
// persisted Grant, the access-token aud claim, the per-audience
// access-token format selector at /token) see one shape regardless of
// what the wire carried.
func TestRequest_Validate_ResourceCanonicalisation(t *testing.T) {
	t.Parallel()

	const registered = "https://api.example.com/orders"

	cases := []struct {
		name      string
		request   string
		want      string
		wantErr   error
		registry  []string
		clientNil bool
	}{
		{
			name:    "mixed-case host accepted, canonical surfaces",
			request: "https://API.Example.COM/orders",
			want:    registered,
		},
		{
			name:    "trailing slash accepted, canonical surfaces",
			request: "https://api.example.com/orders/",
			want:    registered,
		},
		{
			name:    "default port stripped",
			request: "https://api.example.com:443/orders",
			want:    registered,
		},
		{
			name:    "fragment rejected",
			request: "https://api.example.com/orders#frag",
			wantErr: authorize.ErrResourceInvalid,
		},
		{
			name:    "userinfo rejected",
			request: "https://user@api.example.com/orders",
			wantErr: authorize.ErrResourceInvalid,
		},
		{
			name:    "relative URI rejected",
			request: "/orders",
			wantErr: authorize.ErrResourceInvalid,
		},
		{
			name:     "registered allowlist with non-canonical entry still matches canonical request",
			request:  registered,
			want:     registered,
			registry: []string{"https://API.Example.COM/orders/"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			values.Set("resource", tc.request)

			client := goodClient()
			if tc.registry != nil {
				client.Resources = tc.registry
			} else {
				client.Resources = []string{registered}
			}

			req, parseErr := authorize.ParseValues(values)
			if parseErr != nil {
				t.Fatalf("ParseValues: %v", parseErr)
			}
			err := req.Validate(client, nil, authorize.Policy{PKCERequired: true})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err=%v want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if req.Resource != tc.want {
				t.Errorf("req.Resource=%q want %q (canonical form must surface on validated value)",
					req.Resource, tc.want)
			}
		})
	}
}

// TestRequest_Validate_DuplicateResourceParameters confirms the v1 single-
// resource posture: because the request model persists one Resource string,
// repeated wire entries are rejected instead of silently selecting one.
//
// The rejection is the parse-time sentinel, which carries the validator's
// wire shape (invalid_target / "resource indicator is malformed") but is
// not redirect-safe: the parser runs before any client lookup.
func TestRequest_Validate_DuplicateResourceParametersRejected(t *testing.T) {
	t.Parallel()

	values := goodValues()
	values["resource"] = []string{"https://api.example.com", "https://api.example.com"}

	_, err := authorize.ParseValues(values)
	if !errors.Is(err, authorize.ErrResourceDuplicated) {
		t.Fatalf("err=%v want ErrResourceDuplicated", err)
	}
	if got := err.Error(); got != authorize.ErrResourceInvalid.Error() {
		t.Errorf("wire shape=%q want %q (the RP must not see a different envelope)",
			got, authorize.ErrResourceInvalid.Error())
	}
	if authorize.IsRedirectSafe(err) {
		t.Error("IsRedirectSafe = true; a parse-time rejection has no trusted redirect target")
	}
}

// TestRequest_Validate_RedirectURIAttackVariants enumerates the
// attacker-supplied redirect_uri shapes that exact-byte matching MUST
// reject. The library's posture is the strictest one in the OAuth
// ecosystem — equality on the registered string, no scheme/host
// case-folding, no path normalisation, no port-default collapsing.
// Every variant below has a documented bypass in another OP family;
// the test pins the rejection so a future "ergonomic" relaxation
// surfaces immediately.
//
// Tracks:
//   - CVE-2024-8883 (another OP; wildcard / suffix bypass of an earlier
//     redirect-URI patch via crafted variants).
//   - CVE-2020-15234 (another OAuth library; case-variant redirect_uri matched a
//     case-different registration).
//   - GHSA-rfq3-w54c-f9q5 (loopback redirect rule allowed
//     host/query override; the fix narrows runtime variation to the
//     port only — exact-string match here is even stricter).
//   - CVE-2026-3872 (another OP; wildcard redirect URI path traversal
//     via `..;/` in the OIDC auth endpoint).
//   - CVE-2026-7504 (another OP; wildcard redirect URI parser confusion
//     through multiple `@` bytes in the userinfo / authority segment).
//   - CVE-2026-137431 (another OP; redirect_uri carrying its own "code"
//     response parameter).
//   - RFC 6749 §3.1.2.3 / RFC 9700 §4.1 which mandate "complete client
//     redirection URI matching" for non-loopback URIs.
func TestRequest_Validate_RedirectURIAttackVariants(t *testing.T) {
	t.Parallel()

	// Registered: "https://rp.example.com/cb" (see goodClient).
	cases := []struct {
		name string
		uri  string
	}{
		{"scheme_uppercase", "HTTPS://rp.example.com/cb"},
		{"scheme_mixed", "Https://rp.example.com/cb"},
		{"scheme_downgrade", "http://rp.example.com/cb"},
		{"host_uppercase", "https://RP.EXAMPLE.COM/cb"},
		{"host_mixed", "https://Rp.Example.com/cb"},
		{"host_suffix_attack", "https://rp.example.com.attacker.example/cb"},
		{"host_prefix_attack", "https://attacker.rp.example.com/cb"},
		{"trailing_slash", "https://rp.example.com/cb/"},
		{"fragment_appended", "https://rp.example.com/cb#frag"},
		{"query_appended", "https://rp.example.com/cb?evil=1"},
		{"response_parameter_appended", "https://rp.example.com/cb?code=x"},
		{"response_parameter_after_double_question_mark", "https://rp.example.com/cb??code=x"},
		{"path_case_variant", "https://rp.example.com/CB"},
		{"path_case_variant_mixed", "https://rp.example.com/Cb"},
		{"path_double_slash", "https://rp.example.com//cb"},
		{"path_dot_segment", "https://rp.example.com/./cb"},
		{"path_parent_dot_segment", "https://rp.example.com/x/../cb"},
		{"path_semicolon_parent_dot_segment", "https://rp.example.com/cb/..;/admin"},
		{"path_pct_encoded", "https://rp.example.com/c%62"}, // %62 = 'b'
		{"path_trailing_pct_space", "https://rp.example.com/cb%20"},
		{"explicit_default_port", "https://rp.example.com:443/cb"},
		{"alternate_port", "https://rp.example.com:8443/cb"},
		{"userinfo_smuggling", "https://attacker.example@rp.example.com/cb"},
		{"userinfo_with_pass", "https://u:p@rp.example.com/cb"},
		{"userinfo_multi_at", "https://rp.example.com@@attacker.example/cb"},
		{"empty_string", ""},
		{"javascript_scheme", "javascript:alert(1)"},
		{"data_scheme", "data:text/html,evil"},
		{"file_scheme", "file:///etc/passwd"},
		{"newline_injection", "https://rp.example.com/cb\nLocation:%20https://attacker.example"},
		{"null_byte", "https://rp.example.com/cb\x00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			values.Set("redirect_uri", tc.uri)
			req, parseErr := authorize.ParseValues(values)
			var gotErr error
			if parseErr != nil {
				gotErr = parseErr
			} else {
				gotErr = req.Validate(goodClient(), nil, authorize.Policy{
					PKCERequired:         true,
					StateOrNonceRequired: true,
				})
			}
			if gotErr == nil {
				t.Fatalf("redirect_uri=%q: Validate accepted; exact-match contract violated", tc.uri)
			}
			// All variants here either fail at parse (empty / malformed)
			// or at the redirect-target gate. The redirect-target error
			// MUST be ErrRedirectURIInvalid (or ErrRedirectURIRequired
			// for the empty case); a parser-level rejection is also
			// acceptable as long as the request never reaches a state
			// where it could redirect to the attacker URI.
			if !errors.Is(gotErr, authorize.ErrRedirectURIInvalid) &&
				!errors.Is(gotErr, authorize.ErrRedirectURIRequired) &&
				parseErr == nil {
				t.Fatalf("redirect_uri=%q: err=%v want Err{RedirectURIInvalid|Required}", tc.uri, gotErr)
			}
			if authorize.IsRedirectSafe(gotErr) {
				t.Fatalf("redirect_uri=%q: IsRedirectSafe true; attacker URI MUST NOT be honoured", tc.uri)
			}
		})
	}
}

func TestRequest_Validate_LoopbackRedirectAllowsAnyPort(t *testing.T) {
	t.Parallel()

	client := goodClient()
	client.PublicClient = true
	client.ApplicationType = "native"
	client.RedirectURIs = []string{
		"http://127.0.0.1/cb",
		"http://[::1]/cb",
		"http://localhost/cb",
	}

	cases := []string{
		"http://127.0.0.1:49152/cb",
		"http://[::1]:4242/cb",
		// localhost mirrors the registration carve-out (RFC 8252 §7.3 /
		// OIDC Reg §2): native clients may register http://localhost/cb
		// and dial back on an ephemeral port. The authorize-side
		// wildcard MUST admit both port-bearing and bare forms; before
		// the fix only the IP literals were honoured and the typical
		// native-app flow broke at the authorize step despite the
		// registration succeeding.
		"http://localhost:49152/cb",
		"http://localhost:8080/cb",
	}
	for _, uri := range cases {
		t.Run(uri, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			values.Set("redirect_uri", uri)
			req, err := authorize.ParseValues(values)
			if err != nil {
				t.Fatalf("ParseValues: %v", err)
			}
			if err := req.Validate(client, nil, authorize.Policy{
				PKCERequired:         true,
				NonceRequired:        true,
				StateOrNonceRequired: true,
			}); err != nil {
				t.Fatalf("Validate(%q): %v", uri, err)
			}
		})
	}
}

func TestRequest_Validate_LoopbackRedirectWildcardRequiresNativeOrPublicClient(t *testing.T) {
	t.Parallel()

	client := goodClient()
	client.RedirectURIs = []string{"http://127.0.0.1/cb"}
	values := goodValues()
	values.Set("redirect_uri", "http://127.0.0.1:49152/cb")
	req, err := authorize.ParseValues(values)
	if err != nil {
		t.Fatalf("ParseValues: %v", err)
	}
	err = req.Validate(client, nil, authorize.Policy{
		PKCERequired:         true,
		NonceRequired:        true,
		StateOrNonceRequired: true,
	})
	if !errors.Is(err, authorize.ErrRedirectURIInvalid) {
		t.Fatalf("Validate err=%v want ErrRedirectURIInvalid", err)
	}
}

// TestRequest_Validate_LoopbackRedirectAnyPortRelaxesThePortOnly holds the
// match to the port for a client the rule applies to: a bare "?" or "#" is a
// different URI, as it is for a non-loopback redirect_uri.
func TestRequest_Validate_LoopbackRedirectAnyPortRelaxesThePortOnly(t *testing.T) {
	t.Parallel()

	client := goodClient()
	client.PublicClient = true
	client.RedirectURIs = []string{"http://127.0.0.1/cb", "http://[::1]/cb"}

	for _, uri := range []string{
		"http://127.0.0.1:49152/cb#",
		"http://127.0.0.1:49152/cb?",
		"http://127.0.0.1:49152/cb?#",
		"http://127.0.0.1/cb#",
		"http://127.0.0.1/cb?",
		"http://[::1]:49152/cb#",
		"http://[::1]:49152/cb?",
		"http://127.0.0.1:49152/cb#f",
		"http://127.0.0.1:49152/cb?x=1",
		"http://127.0.0.1:49152/cb/extra",
		"http://[::1]:49152/cb/extra",
		"http://127.0.0.1:49152/other",
		"http://localhost:49152/cb",
		"http://127.0.0.2:49152/cb",
	} {
		t.Run(uri, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			values.Set("redirect_uri", uri)
			req, err := authorize.ParseValues(values)
			if err != nil {
				t.Fatalf("ParseValues: %v", err)
			}
			err = req.Validate(client, nil, authorize.Policy{PKCERequired: true})
			if !errors.Is(err, authorize.ErrRedirectURIInvalid) {
				t.Fatalf("Validate(%q) err=%v want ErrRedirectURIInvalid", uri, err)
			}
		})
	}
}

// TestRequest_Validate_PKCEPolicyConditional covers the profile-
// conditional gate: with Policy{PKCERequired:false} a request that
// omits code_challenge MUST be accepted (the OIDC vanilla path that
// the OIDC Basic certification suite drives), while with
// Policy{PKCERequired:true} the same request MUST be rejected with
// ErrPKCERequired (the FAPI 2.0 / OAuth 2.1 posture). The two
// branches share a single fixture so a regression that flips the
// default surfaces here.
func TestRequest_Validate_PKCEPolicyConditional(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T) *authorize.Request {
		t.Helper()
		v := goodValues()
		v.Del("code_challenge")
		v.Del("code_challenge_method")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		return req
	}

	t.Run("absent_challenge_accepted_when_not_required", func(t *testing.T) {
		t.Parallel()
		req := build(t)
		if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: false}); err != nil {
			t.Fatalf("Validate: %v want nil", err)
		}
	})

	t.Run("absent_challenge_rejected_when_required", func(t *testing.T) {
		t.Parallel()
		req := build(t)
		err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true})
		if !errors.Is(err, authorize.ErrPKCERequired) {
			t.Fatalf("err=%v want ErrPKCERequired", err)
		}
	})

	t.Run("present_challenge_format_validated_even_when_optional", func(t *testing.T) {
		t.Parallel()
		// Half-supplied pairs (challenge with no method) MUST still
		// fail format validation regardless of the required flag —
		// otherwise a downgrade would be possible.
		v := goodValues()
		v.Del("code_challenge_method")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: false}); !errors.Is(err, authorize.ErrPKCEMethodUnsupported) {
			t.Errorf("err=%v want ErrPKCEMethodUnsupported", err)
		}
	})
}

// TestRequest_Validate_PublicClientAlwaysRequiresPKCE pins that a
// public or native client MUST carry code_challenge even under the
// non-FAPI default profile (Policy{PKCERequired:false}). Public clients
// cannot authenticate at the token endpoint, so PKCE is their only
// defence against authorization-code interception (RFC 8252 §8.1 /
// OAuth 2.1 §7.6). Confidential clients keep the profile-conditional
// behaviour: an absent challenge is accepted when the flag is off.
func TestRequest_Validate_PublicClientAlwaysRequiresPKCE(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T) *authorize.Request {
		t.Helper()
		v := goodValues()
		v.Del("code_challenge")
		v.Del("code_challenge_method")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		return req
	}

	t.Run("public_client_rejected_without_challenge_in_default_profile", func(t *testing.T) {
		t.Parallel()
		client := goodClient()
		client.PublicClient = true
		err := build(t).Validate(client, nil, authorize.Policy{PKCERequired: false})
		if !errors.Is(err, authorize.ErrPKCERequired) {
			t.Fatalf("err=%v want ErrPKCERequired", err)
		}
	})

	t.Run("native_client_rejected_without_challenge_in_default_profile", func(t *testing.T) {
		t.Parallel()
		client := goodClient()
		client.ApplicationType = "native"
		err := build(t).Validate(client, nil, authorize.Policy{PKCERequired: false})
		if !errors.Is(err, authorize.ErrPKCERequired) {
			t.Fatalf("err=%v want ErrPKCERequired", err)
		}
	})

	t.Run("public_client_accepted_with_challenge", func(t *testing.T) {
		t.Parallel()
		client := goodClient()
		client.PublicClient = true
		v := goodValues() // carries code_challenge + method
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if err := req.Validate(client, nil, authorize.Policy{PKCERequired: false}); err != nil {
			t.Fatalf("Validate: %v want nil", err)
		}
	})

	t.Run("confidential_client_still_optional_in_default_profile", func(t *testing.T) {
		t.Parallel()
		// Regression guard: the public-client gate MUST NOT leak into
		// confidential clients, which stay governed by PKCERequired alone.
		if err := build(t).Validate(goodClient(), nil, authorize.Policy{PKCERequired: false}); err != nil {
			t.Fatalf("Validate: %v want nil (confidential client, flag off)", err)
		}
	})
}

// TestRequest_Validate_OpenIDScopeOptional covers the policy-
// conditional gate for the OIDC Core 1.0 §3.1.2.1 "openid" scope
// requirement. With Policy{OpenIDScopeOptional:false} (the default)
// a request that drops "openid" surfaces ErrScopeMissingOpenID — the
// shape pinned by the missing_openid_scope row in the sentinel
// table. With Policy{OpenIDScopeOptional:true} the same request
// MUST be accepted so the embedder can serve plain OAuth 2.0
// authorization_code on the same /authorize endpoint. The other
// scope checks (client.Scopes intersection, AllowedClients
// allowlist) keep firing under either policy; the only relaxation
// is the "openid presence" gate.
func TestRequest_Validate_OpenIDScopeOptional(t *testing.T) {
	t.Parallel()

	t.Run("missing_openid_accepted_when_optional", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		v.Set("scope", "profile email")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if err := req.Validate(goodClient(), nil, authorize.Policy{
			PKCERequired:        true,
			OpenIDScopeOptional: true,
		}); err != nil {
			t.Fatalf("Validate: %v want nil (openid optional)", err)
		}
	})

	t.Run("scope_intersection_still_enforced_when_optional", func(t *testing.T) {
		t.Parallel()

		// "admin" is not in goodClient().Scopes — even with the
		// openid gate lifted, the client-registered intersection
		// MUST still surface ErrScopeNotPermitted. This pins that
		// the option lifts ONLY the OIDC openid presence check, not
		// the broader scope authorisation surface.
		v := goodValues()
		v.Set("scope", "profile admin")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		gotErr := req.Validate(goodClient(), nil, authorize.Policy{
			PKCERequired:        true,
			OpenIDScopeOptional: true,
		})
		if !errors.Is(gotErr, authorize.ErrScopeNotPermitted) {
			t.Fatalf("err=%v want ErrScopeNotPermitted", gotErr)
		}
	})

	t.Run("allowlist_still_enforced_when_optional", func(t *testing.T) {
		t.Parallel()

		// Scope is registered on the client but the registry
		// allowlist excludes it; ErrScopeClientNotAllowed must
		// still fire when the openid gate is lifted.
		clientWithBilling := goodClient()
		clientWithBilling.Scopes = append(clientWithBilling.Scopes, "billing:write")
		reg := scoperegistry.New([]scoperegistry.Entry{
			{Name: "billing:write", Public: true, AllowedClients: []string{"svc-billing"}},
		})
		v := goodValues()
		v.Set("scope", "billing:write")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		gotErr := req.Validate(clientWithBilling, reg, authorize.Policy{
			PKCERequired:        true,
			OpenIDScopeOptional: true,
		})
		if !errors.Is(gotErr, authorize.ErrScopeClientNotAllowed) {
			t.Fatalf("err=%v want ErrScopeClientNotAllowed", gotErr)
		}
	})
}

// TestRequest_Validate_NoncePolicyConditional covers the policy-
// conditional gate for nonce: with Policy{NonceRequired:false} a
// request that omits nonce MUST be accepted (the OIDC Core 1.0 errata
// path the OIDC Basic certification suite drives), while with
// Policy{NonceRequired:true} the same request MUST be rejected with
// ErrNonceRequired (the FAPI 2.0 posture).
func TestRequest_Validate_NoncePolicyConditional(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T) *authorize.Request {
		t.Helper()
		v := goodValues()
		v.Del("nonce")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		return req
	}

	t.Run("absent_nonce_accepted_when_not_required", func(t *testing.T) {
		t.Parallel()
		req := build(t)
		if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true, NonceRequired: false}); err != nil {
			t.Fatalf("Validate: %v want nil", err)
		}
	})

	t.Run("absent_nonce_rejected_when_required", func(t *testing.T) {
		t.Parallel()
		req := build(t)
		err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true, NonceRequired: true})
		if !errors.Is(err, authorize.ErrNonceRequired) {
			t.Fatalf("err=%v want ErrNonceRequired", err)
		}
	})
}

// TestParseValues_DuplicateParameter covers both duplicate branches:
// identical and conflicting repeats are rejected alike.
// TestParseValues_DuplicateParameter pins the HTTP-parameter-pollution
// gate: a single-valued authorization request parameter that appears more
// than once is a hard [ErrDuplicateParameter], whether the repeated
// values are identical or conflicting. Rejecting the pollution at parse
// time is what stops a duplicated request parameter from ever reaching
// the response builder and being reflected as a duplicated response
// parameter.
//
// Tracks: CVE-2026-9689 (another OP) — HTTP parameter pollution on the OIDC
// redirect_uri let a repeated request parameter be reflected into the
// authorization response as a duplicated response parameter. The
// structural property is that a repeated single-valued request parameter
// (redirect_uri / state / response_type) is rejected before any response
// is built.
func TestParseValues_DuplicateParameter(t *testing.T) {
	t.Parallel()

	t.Run("identical_rejected", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		v["state"] = []string{"state-abc", "state-abc"}
		_, err := authorize.ParseValues(v)
		if !errors.Is(err, authorize.ErrDuplicateParameter) {
			t.Fatalf("err=%v want ErrDuplicateParameter", err)
		}
	})

	t.Run("redirect_uri_duplicate_rejected", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		v["redirect_uri"] = []string{"https://rp.example/cb", "https://rp.example/cb"}
		_, err := authorize.ParseValues(v)
		if !errors.Is(err, authorize.ErrDuplicateParameter) {
			t.Fatalf("err=%v want ErrDuplicateParameter", err)
		}
	})

	t.Run("conflicting_rejected", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		v["state"] = []string{"state-abc", "state-xyz"}
		_, err := authorize.ParseValues(v)
		if !errors.Is(err, authorize.ErrDuplicateParameter) {
			t.Fatalf("err=%v want ErrDuplicateParameter", err)
		}
	})

	t.Run("scope_repeated_entry_rejected", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		v["scope"] = []string{"openid", "openid profile"}
		_, err := authorize.ParseValues(v)
		if !errors.Is(err, authorize.ErrDuplicateParameter) {
			t.Fatalf("err=%v want ErrDuplicateParameter", err)
		}
	})
}

// TestParseValues_ScopeDeduplicationOrder confirms that order is preserved
// and duplicates collapse to the first occurrence.
func TestParseValues_ScopeDeduplicationOrder(t *testing.T) {
	t.Parallel()

	v := goodValues()
	v.Set("scope", "openid email openid profile email")
	req, err := authorize.ParseValues(v)
	if err != nil {
		t.Fatalf("ParseValues: %v", err)
	}
	want := []string{"openid", "email", "profile"}
	if len(req.Scope) != len(want) {
		t.Fatalf("scope=%v want %v", req.Scope, want)
	}
	for i, s := range want {
		if req.Scope[i] != s {
			t.Errorf("scope[%d]=%q want %q", i, req.Scope[i], s)
		}
	}
}

func TestParseValues_ScopeUsesASCIISpaceGrammar(t *testing.T) {
	t.Parallel()

	v := goodValues()
	v.Set("scope", "openid\tprofile email")
	req, err := authorize.ParseValues(v)
	if err != nil {
		t.Fatalf("ParseValues: %v", err)
	}
	want := []string{"openid\tprofile", "email"}
	if len(req.Scope) != len(want) {
		t.Fatalf("scope=%v want %v", req.Scope, want)
	}
	for i, s := range want {
		if req.Scope[i] != s {
			t.Errorf("scope[%d]=%q want %q", i, req.Scope[i], s)
		}
	}
}

// TestParseValues_MaxAgeBoundaries exercises the three cases the parser
// must distinguish: absent, zero (accepted), and any negative / non-integer
// (rejected).
func TestParseValues_MaxAgeBoundaries(t *testing.T) {
	t.Parallel()

	t.Run("absent_yields_nil", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if req.MaxAge != nil {
			t.Errorf("MaxAge=%v want nil", req.MaxAge)
		}
	})

	t.Run("zero_accepted", func(t *testing.T) {
		t.Parallel()

		v := goodValues()
		v.Set("max_age", "0")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if req.MaxAge == nil || *req.MaxAge != 0 {
			t.Errorf("MaxAge=%v want pointer to 0", req.MaxAge)
		}
		if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true}); err != nil {
			t.Errorf("Validate: %v", err)
		}
	})
}

// TestValidate_PromptCombinations exercises the prompt grammar's accepted
// shape ("login consent") to complement the negative cases in the sentinel
// table.
func TestValidate_PromptCombinations(t *testing.T) {
	t.Parallel()

	v := goodValues()
	v.Set("prompt", "login consent")
	req, err := authorize.ParseValues(v)
	if err != nil {
		t.Fatalf("ParseValues: %v", err)
	}
	if err := req.Validate(goodClient(), nil, authorize.Policy{PKCERequired: true}); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

// TestValidate_ScopeAllowedClients pins the AllowedClients contract
// at the validator boundary. The scenarios are:
//
//   - allowlist contains the requesting client → no error.
//   - allowlist excludes the requesting client → ErrScopeClientNotAllowed.
//   - the registry itself is nil → allowlist check is skipped, so a
//     scope the embedder modelled as "client-locked" still validates
//     when the OP was built without a registry. The intersection check
//     against client.Scopes still runs and is what guards the request
//     in that mode.
func TestValidate_ScopeAllowedClients(t *testing.T) {
	t.Parallel()

	// Use a client whose registered Scopes include both the standard
	// and the locked-down billing:write entry; that way the table can
	// exercise allowlist behaviour without the unrelated
	// ErrScopeNotPermitted firing first.
	clientWithBilling := func() *store.Client {
		c := goodClient()
		c.Scopes = append(c.Scopes, "billing:write")
		return c
	}

	t.Run("listed_client_admitted", func(t *testing.T) {
		t.Parallel()

		reg := scoperegistry.New([]scoperegistry.Entry{
			{Name: "billing:write", Public: true, AllowedClients: []string{"client-1", "svc-admin"}},
		})
		v := goodValues()
		v.Set("scope", "openid billing:write")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if err := req.Validate(clientWithBilling(), reg, authorize.Policy{PKCERequired: true}); err != nil {
			t.Errorf("listed client must be admitted: %v", err)
		}
	})

	t.Run("unlisted_client_rejected", func(t *testing.T) {
		t.Parallel()

		reg := scoperegistry.New([]scoperegistry.Entry{
			{Name: "billing:write", Public: true, AllowedClients: []string{"svc-billing"}},
		})
		v := goodValues()
		v.Set("scope", "openid billing:write")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		gotErr := req.Validate(clientWithBilling(), reg, authorize.Policy{PKCERequired: true})
		if !errors.Is(gotErr, authorize.ErrScopeClientNotAllowed) {
			t.Fatalf("err=%v want ErrScopeClientNotAllowed", gotErr)
		}
		if !authorize.IsRedirectSafe(gotErr) {
			t.Error("ErrScopeClientNotAllowed must be redirect-safe (post-redirect-URI validation)")
		}
	})

	t.Run("nil_registry_skips_allowlist", func(t *testing.T) {
		t.Parallel()

		// With nil registry the allowlist is not enforced; the
		// client's intersection is the only gate. Use a client that
		// already has billing:write so intersection passes; this
		// confirms the validator falls through to no-error.
		v := goodValues()
		v.Set("scope", "openid billing:write")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if err := req.Validate(clientWithBilling(), nil, authorize.Policy{PKCERequired: true}); err != nil {
			t.Errorf("nil registry must skip allowlist enforcement, got %v", err)
		}
	})
}

// TestIsRedirectSafe_ParseTimeErrorsAreNeverRedirectSafe drives every
// rejection [authorize.ParseValues] can produce and asserts none of them
// is classified redirect-safe. The parser runs before any client has been
// looked up, so the request's redirect_uri is still an unverified claim;
// a sentinel that leaked into the "safe" set would let a caller that
// consults the predicate on a parse error redirect to an attacker-chosen
// target with the OAuth error parameters attached.
//
// Tracks: CVE-2026-41479 — an authorize-time error was redirected to an
// unvalidated redirect_uri because the error path ran before the
// client and its registered redirect_uri were resolved. Same class as
// CVE-2026-44681, reached through a different parser error; both are
// refused by the same "never redirect-safe before resolution" rule.
func TestIsRedirectSafe_ParseTimeErrorsAreNeverRedirectSafe(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(url.Values)
		want   error
	}{
		{
			name:   "duplicate_single_valued_parameter",
			mutate: func(v url.Values) { v["state"] = []string{"a", "b"} },
			want:   authorize.ErrDuplicateParameter,
		},
		{
			name:   "duplicate_resource",
			mutate: func(v url.Values) { v["resource"] = []string{"https://a.example", "https://b.example"} },
			want:   authorize.ErrResourceDuplicated,
		},
		{
			name:   "max_age_not_an_integer",
			mutate: func(v url.Values) { v.Set("max_age", "abc") },
			want:   authorize.ErrMaxAgeInvalid,
		},
		{
			name:   "claims_not_json",
			mutate: func(v url.Values) { v.Set("claims", "{not json") },
			want:   authorize.ErrClaimsRequestInvalid,
		},
		{
			name:   "request_uri_is_not_a_par_urn",
			mutate: func(v url.Values) { v.Set("request_uri", "https://attacker.example/req") },
			want:   authorize.ErrInvalidRequestURI,
		},
		{
			name:   "request_uri_malformed",
			mutate: func(v url.Values) { v.Set("request_uri", "https://rp.example/\x01") },
			want:   authorize.ErrParameterMalformedEarly,
		},
		{
			name:   "duplicate_resource_malformed",
			mutate: func(v url.Values) { v["resource"] = []string{"https://a.example", "https://b.example\x00"} },
			want:   authorize.ErrParameterMalformedEarly,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			tc.mutate(values)
			_, err := authorize.ParseValues(values)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
			if authorize.IsRedirectSafe(err) {
				t.Errorf("IsRedirectSafe(%v) = true; parse-time errors have no trusted redirect target", err)
			}
		})
	}
}

// TestIsRedirectSafe_NonPackageError confirms that callers passing in an
// unrelated error get false: the helper must not make redirect-safety
// claims about errors it did not produce.
func TestIsRedirectSafe_NonPackageError(t *testing.T) {
	t.Parallel()

	if authorize.IsRedirectSafe(errors.New("boom")) {
		t.Error("IsRedirectSafe(non-package error) = true; want false")
	}
	if authorize.IsRedirectSafe(nil) {
		t.Error("IsRedirectSafe(nil) = true; want false")
	}
}

// TestParseValues_RequestURIShape pins the structural admission rule on
// "request_uri": only PAR identifiers (urn:ietf:params:oauth:request_uri:*)
// are accepted on the wire. RFC 9101 §5.2.2 admits a generic https URL
// that the OP would have to fetch with the §10.2 hardening applied
// (https-only, size cap, TTL, content-type, SSRF deny-list); the
// library does not implement that fetcher, so admitting a non-PAR
// request_uri would create an SSRF / generic-URL surface with no
// controls. The parser therefore rejects every shape that is not a PAR
// URN. The PAR consumption path uses [authorize.RequestSnapshot]
// rather than ParseValues, so the URN identifier itself never needs
// to flow through this gate; the field reaches ParseValues only on
// the wire-form path that this test pins.
//
// IsRedirectSafe MUST be false for every rejected row: redirect_uri
// has not been validated when the request_uri shape fails, so the
// caller MUST render an inline error rather than redirect. The PAR-
// URN-prefixed accept row complements the rejection set so a future
// regression that flips the comparison surfaces immediately.
func TestParseValues_RequestURIShape(t *testing.T) {
	t.Parallel()

	t.Run("par_urn_accepted", func(t *testing.T) {
		t.Parallel()
		v := goodValues()
		// 128-bit base64url entropy suffix, mirroring the format
		// internal/parendpoint emits.
		v.Set("request_uri", "urn:ietf:params:oauth:request_uri:abc123def456ghi789jkl012mno345pq")
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if req.RequestURI == "" {
			t.Error("RequestURI not preserved on parsed Request")
		}
	})

	t.Run("par_urn_uppercase_scheme_accepted", func(t *testing.T) {
		t.Parallel()
		// RFC 8141 §1.2: the URN scheme is case-insensitive. The
		// parser compares the prefix bytes case-insensitively so a
		// client that sent "URN:" (or any mixed-case variant) is
		// still admitted. The body — which the PAR store keys on at
		// consumption — stays case-sensitive at the persistence
		// layer.
		v := goodValues()
		v.Set("request_uri", "URN:IETF:PARAMS:OAUTH:REQUEST_URI:abc123def456ghi789jkl012mno345pq")
		if _, err := authorize.ParseValues(v); err != nil {
			t.Fatalf("ParseValues: %v want nil for case-variant URN scheme", err)
		}
	})

	t.Run("par_urn_mixed_case_scheme_accepted", func(t *testing.T) {
		t.Parallel()
		// Same case-insensitivity rule under a non-uniform mix. Pin
		// the explicit shape so a regression that special-cases all-
		// upper or all-lower without the byte-wise variant surfaces.
		v := goodValues()
		v.Set("request_uri", "Urn:Ietf:Params:Oauth:Request_Uri:abc123def456ghi789jkl012mno345pq")
		if _, err := authorize.ParseValues(v); err != nil {
			t.Fatalf("ParseValues: %v want nil for mixed-case URN scheme", err)
		}
	})

	rejectCases := []struct {
		name string
		uri  string
	}{
		{"https_url", "https://attacker.example/req"},
		{"http_url", "http://attacker.example/req"},
		{"https_localhost", "https://localhost/req"},
		{"https_internal_ip", "https://10.0.0.1/req"},
		{"file_scheme", "file:///etc/passwd"},
		{"javascript_scheme", "javascript:alert(1)"},
		{"data_scheme", "data:text/plain,hello"},
		{"plain_path", "/par/abc"},
		{"empty_with_whitespace", "   "},
		{"leading_whitespace", " urn:ietf:params:oauth:request_uri:abc"},
		{"different_urn_namespace", "urn:example:foo"},
		{"different_oauth_urn", "urn:ietf:params:oauth:token-exchange:abc"},
		{"prefix_mutation_dashes", "urn-ietf-params-oauth-request_uri:abc"},
		{"prefix_typo_no_underscore", "urn:ietf:params:oauth:requesturi:abc"},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Parallel()
			v := goodValues()
			v.Set("request_uri", tc.uri)
			req, err := authorize.ParseValues(v)
			if !errors.Is(err, authorize.ErrInvalidRequestURI) {
				t.Fatalf("ParseValues(%q): err=%v want ErrInvalidRequestURI", tc.uri, err)
			}
			if req != nil {
				t.Errorf("ParseValues(%q): non-nil request returned alongside the error", tc.uri)
			}
			if authorize.IsRedirectSafe(err) {
				t.Errorf("ParseValues(%q): IsRedirectSafe = true; pre-trust error MUST NOT be redirect-safe", tc.uri)
			}
		})
	}

	t.Run("absent_request_uri_unaffected", func(t *testing.T) {
		t.Parallel()
		// The default canonical fixture omits request_uri; the
		// existing TestParseRequest_HappyGET row already exercises
		// that path, but pin it once more here so a regression that
		// fires the new gate on absent values surfaces explicitly.
		v := goodValues()
		req, err := authorize.ParseValues(v)
		if err != nil {
			t.Fatalf("ParseValues: %v", err)
		}
		if req.RequestURI != "" {
			t.Errorf("RequestURI=%q want empty", req.RequestURI)
		}
	})
}

// TestRequest_Validate_LoopbackWildcardRejectsUserinfoSmuggling pins that the
// native loopback port wildcard is matched on the parsed host, not on a
// string prefix, so userinfo cannot smuggle a foreign host past it.
// Tracks: GHSA-jj7h-c3hg-m23x (Authlib) — loopback prefix match let 127.0.0.1:80@evil host pass
func TestRequest_Validate_LoopbackWildcardRejectsUserinfoSmuggling(t *testing.T) {
	t.Parallel()

	client := goodClient()
	client.PublicClient = true
	client.ApplicationType = "native"
	client.RedirectURIs = []string{"http://127.0.0.1/cb"}

	for _, uri := range []string{
		"http://127.0.0.1:80@evil.example/cb",
		"http://127.0.0.1@evil.example/cb",
	} {
		t.Run(uri, func(t *testing.T) {
			t.Parallel()
			values := goodValues()
			values.Set("redirect_uri", uri)
			req, err := authorize.ParseValues(values)
			if err != nil {
				t.Fatalf("ParseValues: %v", err)
			}
			err = req.Validate(client, nil, authorize.Policy{
				PKCERequired:         true,
				StateOrNonceRequired: true,
			})
			if !errors.Is(err, authorize.ErrRedirectURIInvalid) {
				t.Fatalf("Validate(%q) err=%v want ErrRedirectURIInvalid", uri, err)
			}
		})
	}
}
