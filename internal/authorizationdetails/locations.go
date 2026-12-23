package authorizationdetails

import (
	"errors"

	"github.com/libraz/go-oidc-provider/internal/resourceindicator"
)

// locationsMember is the RFC 9396 §2.2 common data field naming the resource
// servers an element is meant for.
const locationsMember = "locations"

// ErrLocationNotAllowed signals an element whose locations is not an array of
// strings, or names a location outside the allowed resources.
var ErrLocationNotAllowed = errors.New("authorizationdetails: location is not an allowed resource")

// ForAudience returns the elements an access token addressed to audience may
// disclose (RFC 9396 §9.1: "filtered to the specific audience"). An element
// that carries locations is kept only when one of them names an audience; a
// locations that is not an array of strings names none. An element without
// locations is kept.
//
// issuer is the audience of a token requested without a resource. Such a
// token names no resource server to filter for, so every element is kept.
func ForAudience(details []map[string]any, audience []string, issuer string) []map[string]any {
	if len(audience) == 0 || (len(audience) == 1 && audience[0] == issuer) {
		return details
	}
	var out []map[string]any
	for _, el := range details {
		if meantFor(el, audience) {
			out = append(out, el)
		}
	}
	return out
}

func meantFor(el map[string]any, audience []string) bool {
	raw, present := el[locationsMember]
	if !present {
		return true
	}
	locations, ok := stringArray(raw)
	if !ok {
		return false
	}
	for _, location := range locations {
		if resourceindicator.ContainsLabel(audience, location) {
			return true
		}
	}
	return false
}

// CheckLocations returns [ErrLocationNotAllowed] unless every location the
// elements name is one of allowed. An element without locations passes.
func CheckLocations(details []map[string]any, allowed []string) error {
	for _, el := range details {
		raw, present := el[locationsMember]
		if !present {
			continue
		}
		locations, ok := stringArray(raw)
		if !ok || !resourceindicator.SubsetLabel(locations, allowed) {
			return ErrLocationNotAllowed
		}
	}
	return nil
}

// stringArray reads a decoded JSON array whose elements are all strings.
func stringArray(v any) ([]string, bool) {
	elems, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(elems))
	for _, e := range elems {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}
