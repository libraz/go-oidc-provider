package registrationendpoint

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	internaljose "github.com/libraz/go-oidc-provider/internal/jose"
)

func policyErrorFor(m ClientMetadata, stored *ClientMetadata) error {
	_, err := validatePolicy(m, []string{"authorization_code"}, []string{"code"}, nil, nil,
		false, false, false, internaljose.JWEPolicy{}, profilePolicy{stored: stored})
	return err
}

// TestValidatePolicy_DirectionControlInURIHost holds every URI member to one
// rule, and leaves right-to-left names and a control outside the host alone.
func TestValidatePolicy_DirectionControlInURIHost(t *testing.T) {
	t.Parallel()

	const redirect = "https://rp.example.com/cb"
	for _, member := range new(ClientMetadata).uriMembers() {
		name, wantCode := member.name, codeInvalidClientMetadata
		if name == memberRedirectURIs {
			wantCode = codeInvalidRedirectURI
		}
		build := func(uri string) ClientMetadata {
			var value any = uri
			if strings.HasSuffix(name, "uris") {
				value = []string{redirect, uri}
			}
			m := setMember(t, name, value)
			if name != memberRedirectURIs {
				m.RedirectURIs = []string{redirect}
			}
			if name == "request_uris" { // a request object needs a key
				m.JWKsURI = "https://rp.example.com/jwks"
			}
			return m
		}
		for _, uri := range []string{
			"https://ex\u202Eample.com/x", "https://ex%E2%80%AEample.com/x", "https://ex%e2%80%aeample.com/x",
			"https://ex\u202Aample.com/x", "https://ex\u2066ample.com:8443/x", "https://ex%E2%81%A9ample.com/x",
		} {
			m := build(uri)
			var ve *validationError
			if err := policyErrorFor(m, nil); !errors.As(err, &ve) || ve.code != wantCode || !strings.HasPrefix(ve.description, name+" ") {
				t.Errorf("%s %+q: error = %v, want %s naming the member", name, uri, err, wantCode)
			}
			if err := policyErrorFor(m, &m); err != nil {
				t.Errorf("%s %+q as stored: %v", name, uri, err)
			}
		}
		for _, uri := range []string{
			"https://\u05D0\u05D1.example/x", "https://\u9375.example/x", "https://ex\u200Fample.com/x",
			"https://rp.example.com/\u202Ex", "https://rp.example.com/x?q=%E2%80%AE",
		} {
			if err := policyErrorFor(build(uri), nil); err != nil {
				t.Errorf("%s %+q: %v", name, uri, err)
			}
		}
	}

	for _, uri := range []string{"com.example.app://ex\u202Eample/cb", "https://ex\u202Eample.com/cb"} {
		m := ClientMetadata{ApplicationType: "native", TokenEndpointAuthMethod: "none", RedirectURIs: []string{uri}}
		if err := policyErrorFor(m, nil); err == nil {
			t.Errorf("native client: %+q accepted", uri)
		}
	}
}

// TestURIMembers_CoversEveryURIField fails when a URI member is added to the
// metadata without joining the shared host rule.
func TestURIMembers_CoversEveryURIField(t *testing.T) {
	t.Parallel()

	want := 0
	typ := reflect.TypeFor[ClientMetadata]()
	for i := range typ.NumField() {
		if name := typ.Field(i).Name; strings.HasSuffix(name, "URI") || strings.HasSuffix(name, "URIs") {
			want++
		}
	}
	if got := len(new(ClientMetadata).uriMembers()); got != want-1 { // TLSClientAuthSANURI is no address
		t.Errorf("uriMembers lists %d members, the metadata has %d", got, want-1)
	}
}
