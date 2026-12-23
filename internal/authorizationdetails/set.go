package authorizationdetails

import (
	"encoding/json"
	"strconv"
)

// Set answers whether an element is among others. Numbers compare by value,
// since a store may return 10.50 as 10.5; everything else compares exactly.
type Set map[string]struct{}

// NewSet returns the set of elems.
func NewSet(elems []map[string]any) Set {
	s := make(Set, len(elems))
	for _, el := range elems {
		s.Add(el)
	}
	return s
}

// Has reports whether el is in the set.
func (s Set) Has(el map[string]any) bool {
	key, ok := elementKey(el)
	_, found := s[key]
	return ok && found
}

// Add puts el into the set and reports whether it was new.
func (s Set) Add(el map[string]any) bool {
	key, ok := elementKey(el)
	if !ok {
		return true
	}
	if _, found := s[key]; found {
		return false
	}
	s[key] = struct{}{}
	return true
}

// elementKey is el as JSON with sorted member names and one spelling per
// number. The second return is false for a value JSON cannot hold, which
// equals no other.
func elementKey(el map[string]any) (string, bool) {
	raw, err := json.Marshal(oneSpelling(el))
	return string(raw), err == nil
}

// oneSpelling returns a copy of v with every number in the form of [decimal].
// float64 is what a store that decodes without [json.Decoder.UseNumber] yields.
func oneSpelling(v any) any {
	switch v := v.(type) {
	case json.Number:
		if d, ok := decimal(v.String()); ok {
			return json.Number(d)
		}
	case float64:
		if d, ok := decimal(strconv.FormatFloat(v, 'e', -1, 64)); ok {
			return json.Number(d)
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, member := range v {
			out[name] = oneSpelling(member)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = oneSpelling(item)
		}
		return out
	}
	return v
}
