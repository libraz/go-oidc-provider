package op

import (
	"reflect"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
)

// TestFromInternalMetadata_ProjectsEveryMember keeps the ValidateMetadata hook
// aligned with the registration endpoint. A member missing here would be
// accepted and stored while the embedder's policy saw its zero value.
func TestFromInternalMetadata_ProjectsEveryMember(t *testing.T) {
	t.Parallel()

	var in registrationendpoint.ClientMetadata
	src := reflect.ValueOf(&in).Elem()
	for i := range src.NumField() {
		name, field := src.Type().Field(i).Name, src.Field(i)
		switch field.Kind() { //nolint:exhaustive // the default fails on a kind the struct gains.
		case reflect.String:
			field.SetString(name)
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Slice:
			field.Set(reflect.MakeSlice(field.Type(), i+1, i+1))
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		default:
			t.Fatalf("no sample value for %s of kind %s", name, field.Kind())
		}
	}

	out := reflect.ValueOf(fromInternalMetadata(in))
	for i := range src.NumField() {
		name := src.Type().Field(i).Name
		got := out.FieldByName(name)
		if !got.IsValid() {
			t.Errorf("ClientMetadata has no %s; the hook cannot see the member", name)
			continue
		}
		if !reflect.DeepEqual(got.Interface(), src.Field(i).Interface()) {
			t.Errorf("%s = %v, want %v", name, got, src.Field(i))
		}
	}
	if out.NumField() != src.NumField() {
		t.Errorf("ClientMetadata has %d fields, the endpoint's metadata %d", out.NumField(), src.NumField())
	}
}
