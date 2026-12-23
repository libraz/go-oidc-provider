package inmem

import (
	"encoding/json"
	"reflect"
)

// cloneObjectArray deep-copies a []map[string]any (the RFC 9396
// authorization_details), including nested JSON maps and arrays, so a stored
// grant cannot be mutated through a caller-held reference.
func cloneObjectArray(in []map[string]any) []map[string]any {
	if in == nil {
		return nil
	}
	out := make([]map[string]any, len(in))
	for i, m := range in {
		out[i] = cloneMap(m)
	}
	return out
}

func cloneMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	return cloneJSONValue(in).(map[string]any)
}

// cloneJSONValue recursively copies maps and slices while preserving their Go
// type. Claims and authorization details accept arbitrary JSON-compatible
// values, so cloning only map[string]any / []any would still alias legitimate
// typed values such as []string or map[string][]any. A value that contains
// itself comes back as a copy that contains itself.
func cloneJSONValue(v any) any { return jsonCloner{}.value(v) }

// containerID names one map or slice of the value being copied.
type containerID struct {
	kind reflect.Type
	ptr  uintptr
	len  int
}

func idOf(v reflect.Value) containerID { return containerID{v.Type(), v.Pointer(), v.Len()} }

// jsonCloner holds the copy of each container met so far.
type jsonCloner map[containerID]reflect.Value

func (c jsonCloner) value(v any) any {
	// Plain decoded JSON never needs reflection; anything else falls through.
	switch v.(type) {
	case nil, string, bool, float64, json.Number:
		return v
	}
	return c.reflect(reflect.ValueOf(v)).Interface()
}

func (c jsonCloner) reflect(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(reflect.ValueOf(c.value(v.Interface())))
		return out
	case reflect.Map, reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		if done, ok := c[idOf(v)]; ok {
			return done
		}
		return c.container(v)
	default:
		return v
	}
}

// container copies a map or slice, noting the copy before what it contains.
func (c jsonCloner) container(v reflect.Value) reflect.Value {
	if v.Kind() == reflect.Slice {
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		c[idOf(v)] = out
		for i := range v.Len() {
			out.Index(i).Set(c.reflect(v.Index(i)))
		}
		return out
	}
	out := reflect.MakeMapWithSize(v.Type(), v.Len())
	c[idOf(v)] = out
	for iter := v.MapRange(); iter.Next(); {
		out.SetMapIndex(iter.Key(), c.reflect(iter.Value()))
	}
	return out
}
