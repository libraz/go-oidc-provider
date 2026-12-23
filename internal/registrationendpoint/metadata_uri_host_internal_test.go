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
// rule, and leaves a control percent-encoded outside the host alone.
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
			"https://xn--4dbc.example/x", "https://rp.example.com/x?q=%E2%80%AE",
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

// TestValidatePolicy_URIMemberSyntax holds every URI member to RFC 3986 and, for
// http and https, to a host that reads the same in a browser. A stored value
// passes.
func TestValidatePolicy_URIMemberSyntax(t *testing.T) {
	t.Parallel()

	const redirect = "https://rp.example.com/cb"
	xn, syntax, number := "xn-- form", "RFC 3986", "ends in a number"
	for uri, want := range map[string]string{
		"https://rp.example.com/a%5Cb?x=%22":  "",
		"https://RP_1.a-b.example.com:8443/x": "",
		"https://rp.example.com./x":           "",
		"https://1.example.com/x":             "",
		"https://xn--wgv71a.example/x":        "",
		"https://192.0.2.1/x":                 "",
		"https://[2001:db8::1]:8443/x":        "",
		"https://日本.example/x":                xn,
		"https://%E6%97%A5.example/x":         xn,
		"https://ＲＰ.example/x":                xn,
		"https://rp。example/x":                xn,
		"https://rp\u00ad.example/x":          xn,
		"https://0x7f.1/x":                    number,
		"https://2130706433/x":                number,
		"https://192.0.2.1./x":                number,
		"https://192.0.2.010/x":               number,
		"https://rp..example/x":               "ASCII letters",
		"https://.rp.example/x":               "ASCII letters",
		"https://rp\".example/x":              "ASCII letters",
		"https://rp;a.example/x":              "ASCII letters",
		"https://[2001:DB8:0::1]/x":           "[2001:db8::1]",
		"https://[fe80::1%25en0]/x":           "[fe80::1]",
		"https://rp.example.com/日本":           syntax,
		"https://rp.example.com/a b":          syntax,
		"https://rp.example.com/a\\b":         syntax,
		"https://rp.example.com/x?q=\"":       syntax,
		"https://rp.example.com/x?q=%zz":      syntax,
		"https://rp.example.com/x?q={tenant}": syntax,
		"https://rp.example.com/x?q=\u202E":   syntax,
	} {
		for _, member := range new(ClientMetadata).uriMembers() {
			name := member.name
			wantCode := codeInvalidClientMetadata
			var value any = uri
			if strings.HasSuffix(name, "uris") {
				value = []string{redirect, uri}
			}
			m := setMember(t, name, value)
			if name == memberRedirectURIs {
				wantCode = codeInvalidRedirectURI
			} else {
				m.RedirectURIs = []string{redirect}
			}
			if name == "request_uris" { // a request object needs a key
				m.JWKsURI = "https://rp.example.com/jwks"
			}
			err := policyErrorFor(m, nil)
			var ve *validationError
			switch {
			case want == "" && err != nil:
				t.Errorf("%s %+q: %v", name, uri, err)
			case want != "" && (!errors.As(err, &ve) || ve.code != wantCode ||
				!strings.HasPrefix(ve.description, name+" ") || !strings.Contains(ve.description, want)):
				t.Errorf("%s %+q: error = %v, want %s about %q", name, uri, err, wantCode, want)
			}
			if err := policyErrorFor(m, &m); err != nil {
				t.Errorf("%s %+q as stored: %v", name, uri, err)
			}
		}
	}

	native := func(uri string) error {
		return policyErrorFor(ClientMetadata{
			ApplicationType: "native", TokenEndpointAuthMethod: "none", RedirectURIs: []string{uri},
		}, nil)
	}
	for uri, ok := range map[string]bool{
		"com.example.app:/cb": true, "com.example.app://0x7f.1/cb": true, "com.example.app:/日本": false,
	} {
		if err := native(uri); (err == nil) != ok {
			t.Errorf("native %+q: %v, want accepted=%t", uri, err, ok)
		}
	}
}

// TestRequestURIs_EmptyFragment keeps a stored value usable while refusing it
// from a client that sends it for the first time.
func TestRequestURIs_EmptyFragment(t *testing.T) {
	t.Parallel()

	m := ClientMetadata{
		RedirectURIs: []string{"https://rp.example.com/cb"}, JWKsURI: "https://rp.example.com/jwks",
		RequestURIs: []string{"https://rp.example.com/r.jwt#"},
	}
	var ve *validationError
	if err := policyErrorFor(m, nil); !errors.As(err, &ve) || ve.description != "request_uris must not end in an empty fragment" {
		t.Errorf("new value: error = %v", err)
	}
	if err := policyErrorFor(m, &m); err != nil {
		t.Errorf("as stored: %v", err)
	}
}

// TestParseClientMetadata_RefusesNonUnicode keeps a value from being stored
// with a replacement character the client never sent.
func TestParseClientMetadata_RefusesNonUnicode(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		"{\"client_name\":\"a\xff\"}", "{\"redirect_uris\":[\"https://rp.example/\xc3\"]}", "{\"x\xff\":1}",
		`{"client_name":"a\ud800"}`, `{"redirect_uris":["https://rp.example/\udc00"]}`,
	} {
		if _, _, err := parseClientMetadataWithExtras(strings.NewReader(body)); err == nil {
			t.Errorf("%q accepted", body)
		}
	}
	if _, _, err := parseClientMetadataWithExtras(strings.NewReader(`{"client_name":"日本"}`)); err != nil {
		t.Errorf("valid UTF-8 refused: %v", err)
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
