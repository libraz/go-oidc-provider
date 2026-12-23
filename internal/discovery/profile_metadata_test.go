package discovery_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/discovery"
)

func TestValidateIssuer_RefusesNonCanonicalAuthority(t *testing.T) {
	t.Parallel()
	for _, issuer := range []string{
		"https://op.example.com?",
		"https://op.example.com#",
		"https://op.example.com/oidc#",
		"https://u:p@op.example.com",
		"https://u@op.example.com",
		"https://@op.example.com",
		"https://op.example.com:",
		"https://op.example.com:0",
		"https://op.example.com:65536",
		"https://op.example.com:99999",
		"https://:8443",
	} {
		if err := discovery.ValidateIssuer(issuer); err == nil {
			t.Errorf("ValidateIssuer(%q) = nil, want an error", issuer)
		}
	}
	for _, issuer := range []string{"https://op.example.com:1", "https://op.example.com:65535", "https://[2001:db8::1]"} {
		if err := discovery.ValidateIssuer(issuer); err != nil {
			t.Errorf("ValidateIssuer(%q): %v", issuer, err)
		}
	}
}

func TestBuild_MandatoryJARMAdvertisesOnlyJWTModes(t *testing.T) {
	t.Parallel()
	in := baseInput()
	in.Features.AuthorizeEndpoint = true
	in.Features.JARM = true
	in.RequireJARMResponseMode = true
	want := []string{"query.jwt", "fragment.jwt", "form_post.jwt", "jwt"}
	if got := discovery.Build(in).ResponseModesSupported; !slices.Equal(got, want) {
		t.Errorf("response_modes_supported = %v, want %v", got, want)
	}
}

func TestBuild_RequireSignedRequestObject(t *testing.T) {
	t.Parallel()
	for _, required := range []bool{true, false} {
		in := baseInput()
		in.Features.AuthorizeEndpoint = true
		in.Features.JAR = true
		in.RequireSignedRequestObject = required
		raw, err := json.Marshal(discovery.Build(in))
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		got, present := doc["require_signed_request_object"]
		if present != required || (required && got != true) {
			t.Errorf("required=%t: member = %v (present %t)", required, got, present)
		}
	}
}

// TestBuild_JARWithoutAuthorizeEndpoint covers an OP that takes request
// objects at the CIBA endpoint only: nothing there reads a request_uri.
func TestBuild_JARWithoutAuthorizeEndpoint(t *testing.T) {
	t.Parallel()
	in := baseInput()
	in.Features.AuthorizeEndpoint = false
	in.Features.CIBAGrant = true
	in.Features.JAR = true
	doc := discovery.Build(in)
	if !doc.RequestParameterSupported || len(doc.RequestObjectSigningAlgValuesSupported) == 0 {
		t.Errorf("request objects not advertised: %+v", doc)
	}
	if doc.RequestURIParameterSupported || doc.RequireRequestURIRegistration {
		t.Errorf("request_uri_parameter_supported = %t, require_request_uri_registration = %t; want both false",
			doc.RequestURIParameterSupported, doc.RequireRequestURIRegistration)
	}
}
