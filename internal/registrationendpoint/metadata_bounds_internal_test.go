package registrationendpoint

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// setMember returns metadata whose wire member name holds value.
func setMember(t *testing.T, name string, value any) ClientMetadata {
	t.Helper()
	raw, err := json.Marshal(map[string]any{name: value})
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	m, _, err := parseClientMetadataWithExtras(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return m
}

func wantBoundsError(t *testing.T, err error, name string) {
	t.Helper()
	var ve *validationError
	if !errors.As(err, &ve) || ve.code != codeInvalidClientMetadata || !strings.HasPrefix(ve.description, name+" ") {
		t.Errorf("%s: error = %v, want invalid_client_metadata naming it", name, err)
	}
}

func TestValidateStorageBounds_TextMembers(t *testing.T) {
	t.Parallel()

	for _, member := range new(ClientMetadata).textMembers() {
		name, fits, over := member.name, strings.Repeat("a", maxTextBytes), strings.Repeat("a", maxTextBytes+1)
		if name == "client_name" {
			fits, over = strings.Repeat("\u9375", maxClientNameChars), strings.Repeat("\u9375", maxClientNameChars+1)
		}
		if err := validateStorageBounds(setMember(t, name, fits), nil); err != nil {
			t.Errorf("%s at the bound: %v", name, err)
		}
		for _, value := range []string{over, "a\x00b"} {
			m := setMember(t, name, value)
			wantBoundsError(t, validateStorageBounds(m, nil), name)
			if err := validateStorageBounds(m, &m); err != nil {
				t.Errorf("%s as stored: %v", name, err)
			}
		}
	}
}

func TestValidateStorageBounds_ListMembers(t *testing.T) {
	t.Parallel()

	for _, member := range new(ClientMetadata).listMembers() {
		var value any = []string{"ok", "a\x00b"}
		if member.name == "scope" {
			value = "ok a\x00b"
		}
		m := setMember(t, member.name, value)
		wantBoundsError(t, validateStorageBounds(m, nil), member.name)
		if err := validateStorageBounds(m, &m); err != nil {
			t.Errorf("%s as stored: %v", member.name, err)
		}
	}
}

func TestValidateStorageBounds_InvalidUTF8(t *testing.T) {
	t.Parallel()

	wantBoundsError(t, validateStorageBounds(ClientMetadata{ClientName: "a\xff"}, nil), "client_name")
}

func TestValidateStorageBounds_JWKSAndTotal(t *testing.T) {
	t.Parallel()

	keys := func(n int) json.RawMessage { return json.RawMessage(strings.Repeat("a", n)) }
	if err := validateStorageBounds(ClientMetadata{JWKs: keys(maxTextBytes)}, nil); err != nil {
		t.Errorf("jwks at the bound: %v", err)
	}
	long := ClientMetadata{JWKs: keys(maxTextBytes + 1)}
	wantBoundsError(t, validateStorageBounds(long, nil), "jwks")
	if err := validateStorageBounds(long, &long); err != nil {
		t.Errorf("jwks as stored: %v", err)
	}

	// jwks counts twice, a list element one byte more than its length.
	total := func(contact int) ClientMetadata {
		return ClientMetadata{JWKs: keys(50000), Contacts: []string{strings.Repeat("a", contact)}}
	}
	fits, over := total(maxRecordBytes-100000-1), total(maxRecordBytes-100000)
	if err := validateStorageBounds(fits, nil); err != nil {
		t.Errorf("total at the bound: %v", err)
	}
	wantBoundsError(t, validateStorageBounds(over, nil), "the client metadata")
	if err := validateStorageBounds(over, &over); err != nil {
		t.Errorf("total as stored: %v", err)
	}
}

// TestStorageBounds_CoverEveryFreeMember fails when a new metadata field is
// neither bounded nor listed here as one a closed set already bounds.
func TestStorageBounds_CoverEveryFreeMember(t *testing.T) {
	t.Parallel()

	enumerated := func(name string) bool {
		switch name {
		case "GrantTypes", "ResponseTypes", "TokenEndpointAuthMethod", "ApplicationType", "SubjectType":
			return true
		default:
			return strings.HasSuffix(name, "Alg") || strings.HasSuffix(name, "Enc")
		}
	}
	typ := reflect.TypeFor[ClientMetadata]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		if enumerated(field.Name) {
			continue
		}
		var m ClientMetadata
		value := reflect.ValueOf(&m).Elem().Field(i)
		switch value.Interface().(type) {
		case string:
			value.SetString("a\x00b")
		case []string:
			value.Set(reflect.ValueOf([]string{"a\x00b"}))
		case json.RawMessage:
			value.SetBytes(make([]byte, maxTextBytes+1))
		default:
			continue
		}
		if validateStorageBounds(m, nil) == nil {
			t.Errorf("%s has no storage bound", field.Name)
		}
	}
}
