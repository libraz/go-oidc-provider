package registrationendpoint

import (
	"reflect"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/discovery"
	"github.com/libraz/go-oidc-provider/internal/jose"
)

// unservedElsewhere names the alg members servedMembers does not hold.
var unservedElsewhere = map[string]string{
	"authorization_signed_response_alg":              "not persisted; checked by validateUnpersistedMetadata",
	"backchannel_authentication_request_signing_alg": "ignored like an unknown member",
}

func parseMetadata(t *testing.T, body string) ClientMetadata {
	t.Helper()
	m, _, err := parseClientMetadataWithExtras(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse %s: %v", body, err)
	}
	return m
}

// documentWith returns a document whose list member holds one value.
func documentWith(t *testing.T, list string) *discovery.Document {
	t.Helper()
	doc := &discovery.Document{}
	v := reflect.ValueOf(doc).Elem()
	for i := range v.NumField() {
		if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ","); name == list {
			v.Field(i).Set(reflect.ValueOf([]string{"x"}))
			return doc
		}
	}
	t.Fatalf("the discovery document has no member %q", list)
	return nil
}

func algMembers() []string {
	var names []string
	typ := reflect.TypeFor[metadataWire]()
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if strings.HasSuffix(name, "_alg") || strings.HasSuffix(name, "_enc") {
			names = append(names, name)
		}
	}
	return names
}

// TestServedMembers_HoldEveryAlgMember checks each row of the table against
// the wire: the value, the stored value and the advertised list it names.
func TestServedMembers_HoldEveryAlgMember(t *testing.T) {
	t.Parallel()
	rows := map[string]string{}
	for _, row := range servedMembers(ClientMetadata{}, ClientMetadata{}, &discovery.Document{}) {
		rows[row.name] = row.list
	}
	for _, name := range algMembers() {
		list, ok := rows[name]
		if _, excepted := unservedElsewhere[name]; excepted {
			continue
		}
		if !ok {
			t.Errorf("%s is not in servedMembers", name)
			continue
		}
		delete(rows, name)
		sent, stored := parseMetadata(t, `{"`+name+`":"new"}`), parseMetadata(t, `{"`+name+`":"old"}`)
		for _, row := range servedMembers(sent, stored, documentWith(t, list)) {
			if own := row.name == name; own != (row.value == "new") || own != (row.stored == "old") || own != (len(row.advertised) == 1) {
				t.Errorf("%s set: row %+v", name, row)
			}
		}
	}
	for name := range rows {
		t.Errorf("servedMembers row %s is no alg member of the wire format", name)
	}
}

func TestValidateServedMembers(t *testing.T) {
	t.Parallel()
	for _, row := range servedMembers(ClientMetadata{}, ClientMetadata{}, &discovery.Document{}) {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			m := parseMetadata(t, `{"`+row.name+`":"x"}`)
			other := parseMetadata(t, `{"`+row.name+`":"y"}`)
			off := &discovery.Document{}
			err := validateServedMembers(m, profilePolicy{discovery: off})
			if err == nil || !strings.Contains(err.Error(), row.name) || !strings.Contains(err.Error(), row.list) {
				t.Errorf("feature off: err = %v, want one naming %s and %s", err, row.name, row.list)
			}
			if err := validateServedMembers(m, profilePolicy{discovery: off, stored: &other}); err == nil {
				t.Error("feature off, stored value changed: accepted")
			}
			for name, profile := range map[string]profilePolicy{
				"stored value kept": {discovery: off, stored: &m},
				"feature on":        {discovery: documentWith(t, row.list)},
				"no document":       {},
			} {
				if err := validateServedMembers(m, profile); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
}

func TestValidateServedMembers_RequestURIs(t *testing.T) {
	t.Parallel()
	const kept, added = "https://rp.example.com/a", "https://rp.example.com/b"
	stored := ClientMetadata{RequestURIs: []string{kept}}
	off := profilePolicy{discovery: &discovery.Document{}, stored: &stored}
	if err := validateServedMembers(ClientMetadata{RequestURIs: []string{kept}}, off); err != nil {
		t.Errorf("stored request_uris: %v", err)
	}
	if err := validateServedMembers(ClientMetadata{RequestURIs: []string{kept, added}}, off); err == nil {
		t.Error("a new request_uri was accepted without request_uri support")
	}
	on := profilePolicy{discovery: &discovery.Document{RequestURIParameterSupported: true}}
	if err := validateServedMembers(ClientMetadata{RequestURIs: []string{added}}, on); err != nil {
		t.Errorf("with request_uri support: %v", err)
	}
}

func TestValidateGrantOffer(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		requested, allowed []string
		want               string
	}{
		"code offered":              {[]string{"password"}, []string{"authorization_code"}, ""},
		"nothing offered, default":  {nil, []string{}, "offers no grant"},
		"nothing offered, explicit": {[]string{"authorization_code"}, []string{}, "authorization_code"},
		"refresh_token alone":       {[]string{"refresh_token"}, []string{"refresh_token"}, "offers no grant"},
	} {
		err := validateGrantOffer(tc.requested, tc.allowed)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestLeaveOutUnasked(t *testing.T) {
	t.Parallel()
	bare := &discovery.Document{GrantTypesSupported: []string{"authorization_code"}}
	full := &discovery.Document{GrantTypesSupported: []string{"authorization_code", "refresh_token"}, RequestObjectSigningAlgValuesSupported: []string{"ES256"}}
	sent := ClientMetadata{
		GrantTypes: []string{"authorization_code", "refresh_token"}, RequestObjectSigningAlg: "RS256",
		RequestObjectEncryptionAlg: "RSA-OAEP-256", RequestObjectEncryptionEnc: "A256GCM", UserInfoEncryptedResponseAlg: "RSA-OAEP-256",
	}
	left := ClientMetadata{GrantTypes: []string{"authorization_code"}, UserInfoEncryptedResponseAlg: "RSA-OAEP-256"}
	unsigned := ClientMetadata{RequestObjectSigningAlg: "none", RequestObjectEncryptionAlg: "RSA1_5", RequestObjectEncryptionEnc: "A256GCM"}
	alone := ClientMetadata{GrantTypes: []string{"refresh_token"}}
	for name, tc := range map[string]struct {
		sent    ClientMetadata
		profile profilePolicy
		want    ClientMetadata
	}{
		"not served":       {sent, profilePolicy{discovery: bare}, left},
		"served":           {sent, profilePolicy{discovery: full}, sent},
		"stored":           {sent, profilePolicy{discovery: bare, stored: &sent}, sent},
		"admitted nowhere": {unsigned, profilePolicy{discovery: bare}, unsigned},
		"assertion alg, basic": {
			ClientMetadata{TokenEndpointAuthSigningAlg: "RS256"}, profilePolicy{}, ClientMetadata{},
		},
		"assertion alg, HS256": {
			ClientMetadata{TokenEndpointAuthSigningAlg: "HS256"}, profilePolicy{}, ClientMetadata{TokenEndpointAuthSigningAlg: "HS256"},
		},
		"assertion alg, private_key_jwt": {
			ClientMetadata{TokenEndpointAuthMethod: "private_key_jwt", TokenEndpointAuthSigningAlg: "RS256"},
			profilePolicy{},
			ClientMetadata{TokenEndpointAuthMethod: "private_key_jwt", TokenEndpointAuthSigningAlg: "RS256"},
		},
		"refresh_token alone": {alone, profilePolicy{discovery: bare}, alone},
	} {
		if got := leaveOutUnasked(tc.sent, jose.JWEPolicy{}, tc.profile); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
	if len(sent.GrantTypes) != 2 {
		t.Error("the caller's grant_types were changed")
	}
}
