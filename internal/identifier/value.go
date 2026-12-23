package identifier

import (
	"encoding"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

// maxValueDepth ends the walk of a value that contains itself.
const maxValueDepth = 100

// TextValue reports whether every string v holds, map keys and the members of
// nested values included, is [Text]. [encoding/json] writes U+FFFD for a byte
// that is not, so a claim would be signed with another value than it was given.
func TextValue(v any) bool {
	return textValue(reflect.ValueOf(v), maxValueDepth)
}

func textValue(v reflect.Value, depth int) bool {
	if !v.IsValid() {
		return true
	}
	if depth == 0 {
		return false
	}
	if v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		return textValue(v.Elem(), depth-1)
	}
	if ok, done := marshaledText(v, depth); done {
		return ok
	}
	if v.Kind() == reflect.String {
		return Text(v.String())
	}
	return textMembers(v, depth)
}

// textMembers is [textValue] for all that v contains.
func textMembers(v reflect.Value, depth int) bool {
	var members []reflect.Value
	switch v.Kind() { //nolint:exhaustive // The other kinds contain no value.
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			members = append(members, it.Key(), it.Value())
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return true // base64 or numbers
		}
		for i := range v.Len() {
			members = append(members, v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() && f.Tag.Get("json") != "-" {
				members = append(members, v.Field(i))
			}
		}
	}
	return !slices.ContainsFunc(members, func(m reflect.Value) bool { return !textValue(m, depth-1) })
}

// marshaledText judges a value that writes its own JSON or text by what it
// writes. An error is left to the encoder, which meets it again.
func marshaledText(v reflect.Value, depth int) (ok, done bool) {
	if !v.CanInterface() {
		return false, false
	}
	switch m := v.Interface().(type) {
	case json.Marshaler:
		raw, err := m.MarshalJSON()
		if err != nil {
			return true, true
		}
		if !jsontext.IsUnicode(raw) {
			return false, true
		}
		var decoded any
		return json.Unmarshal(raw, &decoded) != nil || textValue(reflect.ValueOf(decoded), depth-1), true
	case encoding.TextMarshaler:
		text, err := m.MarshalText()
		return err != nil || Text(string(text)), true
	}
	return false, false
}
