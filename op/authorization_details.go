package op

import (
	"context"
	"strconv"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/op/store"
)

// AuthorizationDetailType registers one RFC 9396 §2 "type" value the OP
// accepts inside an authorization_details element, paired with a validator
// the embedder uses to enforce the type-specific shape.
//
// The library performs the RFC 9396 §2.1 structural checks (the request is
// a JSON array of objects, each carrying a non-empty string "type" the OP
// recognises), conservative size limits, and the number and "locations"
// rules [WithAuthorizationDetailTypes] describes; the meaning of every
// other member is type-specific and therefore delegated to Validate.
// A nil Validate is rejected at [New]: registering a type without a
// validator would accept arbitrary payloads under that type.
//
// Stable since v1.0.
type AuthorizationDetailType struct {
	// Type is the RFC 9396 §2 "type" identifier (for example
	// "payment_initiation"). It MUST be non-empty and unique across all
	// registered types.
	Type string

	// Validate enforces the type-specific shape of one authorization
	// details element. el is the decoded JSON object (its "type" member
	// equals Type); client is the authenticated client the request
	// belongs to. A non-nil return rejects the request with
	// invalid_authorization_details. Validate MUST NOT mutate el.
	Validate func(ctx context.Context, el map[string]any, client *store.Client) error
}

// WithAuthorizationDetailTypes registers the authorization_details types
// the OP accepts (RFC 9396). The
// authorization_details parameter becomes acceptable at /authorize, /par,
// and /token, the granted details are persisted and echoed on the token
// response and introspection, and discovery advertises
// authorization_details_types_supported.
//
// An access token issued for a resource, and its introspection, carry only
// the elements meant for that resource: an element whose "locations"
// (RFC 9396 §2.2) does not name it is left out, and an element without
// "locations" is kept. The token response lists the same elements. The
// client still reads the full granted set by introspecting its own refresh
// token or querying the grant ([WithGrantManagement]).
//
// Numbers are stored, compared and returned in one spelling, the RFC 8785 one
// with every digit kept: 10.50 becomes 10.5 and 1e2 becomes 100. Validate sees
// the spelling the client sent. A number that is neither a signed 64-bit integer
// nor exactly the shortest decimal of a float64 is refused with
// invalid_authorization_details, since not every store returns it unchanged; a
// client sends such a value as a string. Towards the size limits a number counts
// as if written without an exponent.
//
// Under a FAPI profile each location MUST be one of the client's registered
// Resources, or the request is refused with invalid_authorization_details; a
// client with none registered may send only elements without "locations".
// Without a profile, Validate alone judges "locations".
//
// Validation:
//   - At least one [AuthorizationDetailType] is required.
//   - Each Type MUST be non-empty, valid UTF-8 and free of NUL bytes; each Validate MUST be non-nil.
//   - Duplicate Type values are rejected; the cross-call check runs
//     against the live config so repeated calls and a single variadic
//     call behave identically.
//
// Repeated calls append, so embedders MAY layer a base set with a
// deployment-specific overlay.
//
// [New] fails with [ErrAuthorizationCodeGrantRequired] when none of the
// authorization_code, client_credentials and refresh_token grants is enabled;
// no other grant accepts the parameter.
//
// Stable since v1.0.
func WithAuthorizationDetailTypes(types ...AuthorizationDetailType) Option {
	return optionFunc(func(c *config) error {
		if len(types) == 0 {
			return newConfigurationError("WithAuthorizationDetailTypes requires at least one AuthorizationDetailType", nil)
		}
		for i, dt := range types {
			if err := checkAuthorizationDetailType("WithAuthorizationDetailTypes["+strconv.Itoa(i)+"]", dt); err != nil {
				return err
			}
			if c.hasAuthorizationDetailType(dt.Type) {
				return newConfigurationError("WithAuthorizationDetailTypes: duplicate type "+strconv.Quote(dt.Type), nil)
			}
			c.authorizationDetailTypes = append(c.authorizationDetailTypes, dt)
		}
		c.recordNeedsAuthorizationCode("WithAuthorizationDetailTypes")
		return nil
	})
}

// checkAuthorizationDetailType refuses an entry that is invalid on its own; at
// names it in the error.
func checkAuthorizationDetailType(at string, dt AuthorizationDetailType) error {
	switch {
	case dt.Type == "":
		return newConfigurationError(at+": Type must not be empty", nil)
	case !identifier.Text(dt.Type):
		return newConfigurationError(at+": Type "+strconv.Quote(dt.Type)+" must be valid UTF-8 without a NUL byte", nil)
	case dt.Validate == nil:
		return newConfigurationError(at+": Validate must not be nil for type "+strconv.Quote(dt.Type), nil)
	}
	return nil
}

// hasAuthorizationDetailType reports whether a type with the given
// identifier is already registered on the config.
func (c *config) hasAuthorizationDetailType(typ string) bool {
	for _, dt := range c.authorizationDetailTypes {
		if dt.Type == typ {
			return true
		}
	}
	return false
}

// authorizationDetailRegistry projects the registered types onto the
// internal validator registry the authorize / token endpoints consume.
// Returns nil when no types are registered so the endpoints treat
// authorization_details as an ignorable unknown extension.
func authorizationDetailRegistry(c *config) map[string]authorizationdetails.Validator {
	if len(c.authorizationDetailTypes) == 0 {
		return nil
	}
	reg := make(map[string]authorizationdetails.Validator, len(c.authorizationDetailTypes))
	for _, dt := range c.authorizationDetailTypes {
		reg[dt.Type] = authorizationdetails.Validator(dt.Validate)
	}
	return reg
}

// authorizationDetailTypeNames returns the registered type identifiers in
// registration order, for the discovery advertisement.
func (c *config) authorizationDetailTypeNames() []string {
	if len(c.authorizationDetailTypes) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.authorizationDetailTypes))
	for _, dt := range c.authorizationDetailTypes {
		out = append(out, dt.Type)
	}
	return out
}
