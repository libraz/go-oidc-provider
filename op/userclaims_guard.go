package op

import (
	"context"
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"sync"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
	"github.com/libraz/go-oidc-provider/op/store"
)

// claimKind is the JSON type OpenID Connect Core §5.1 fixes for a
// standard claim.
type claimKind int

const (
	claimString claimKind = iota
	claimBool
	claimNumber
	claimObject
)

//nolint:gochecknoglobals // closed mapping per OpenID Connect Core §5.1; read-only.
var standardClaimKinds = map[string]claimKind{
	"name":                  claimString,
	"given_name":            claimString,
	"family_name":           claimString,
	"middle_name":           claimString,
	"nickname":              claimString,
	"preferred_username":    claimString,
	"profile":               claimString,
	"picture":               claimString,
	"website":               claimString,
	"email":                 claimString,
	"email_verified":        claimBool,
	"gender":                claimString,
	"birthdate":             claimString,
	"zoneinfo":              claimString,
	"locale":                claimString,
	"phone_number":          claimString,
	"phone_number_verified": claimBool,
	"address":               claimObject,
	"updated_at":            claimNumber,
}

// claimTypeGuard is the [store.UserStore] the claim-releasing endpoints
// read through. It drops a standard claim whose Go value does not encode
// as the JSON type §5.1 fixes, and warns once per claim name. Passing the
// value through instead would put, say, email_verified "false" or 0 on
// the wire, which a relying party testing truthiness reads as verified.
//
// It also drops any claim that writes its own JSON, such as a
// [json.RawMessage], when that JSON is not Unicode text: [encoding/json]
// copies it unchanged, and the OP would refuse the ID Token it signed.
//
// Only FindBySubject is consumed on this path, so wrapping cannot hide an
// optional capability of the embedder's store.
type claimTypeGuard struct {
	inner  store.UserStore
	logger *slog.Logger
	warned sync.Map // claim name → struct{}
}

func newClaimTypeGuard(inner store.UserStore, logger *slog.Logger) *claimTypeGuard {
	return &claimTypeGuard{inner: inner, logger: logger}
}

// FindBySubject implements [store.UserStore].
func (g *claimTypeGuard) FindBySubject(ctx context.Context, sub string) (*store.User, error) {
	u, err := g.inner.FindBySubject(ctx, sub)
	if err != nil || u == nil {
		return u, err
	}
	bad := map[string]string{}
	for name, v := range u.Claims {
		if kind, ok := standardClaimKinds[name]; ok && !claimValueIs(kind, v) {
			bad[name] = claimTypeWarning
		} else if !encodesAsUnicode(v) {
			bad[name] = claimTextWarning
		}
	}
	if len(bad) == 0 {
		return u, nil
	}
	claims := make(map[string]any, len(u.Claims))
	for k, v := range u.Claims {
		claims[k] = v
	}
	for name, message := range bad {
		g.warnOnce(message, name, claims[name])
		delete(claims, name)
	}
	out := *u
	out.Claims = claims
	return &out, nil
}

// The two reasons a claim is left out.
const (
	claimTypeWarning = "a standard claim from the user store has the wrong JSON type and is left out of the ID Token and /userinfo; " +
		"convert it in FindBySubject (for example a TINYINT email_verified to bool)"
	claimTextWarning = "a claim from the user store encodes as JSON that is not Unicode text and is left out of the ID Token and /userinfo; " +
		"return valid UTF-8 without half a surrogate pair from FindBySubject"
)

// encodesAsUnicode reports whether the JSON v encodes as is Unicode text. A
// value that does not encode at all is left to the response encoder.
func encodesAsUnicode(v any) bool {
	switch v.(type) {
	case nil, string, bool, int, int64, float64, json.Number:
		return true // a string encodes its invalid bytes as U+FFFD
	}
	raw, err := json.Marshal(v)
	return err != nil || jsontext.IsUnicode(raw)
}

func (g *claimTypeGuard) warnOnce(message, name string, v any) {
	if g.logger == nil {
		return
	}
	if _, seen := g.warned.LoadOrStore(name, struct{}{}); seen {
		return
	}
	g.logger.Warn(
		message,
		"claim", name,
		"go_type", fmt.Sprintf("%T", v),
	)
}

// claimValueIs reports whether v encodes as the JSON type kind. Kinds
// are checked rather than concrete types so a named string or a struct
// address is accepted. A nil value encodes as null, which no standard
// claim admits, and a struct with its own marshaller (time.Time) is not
// assumed to encode as an object.
func claimValueIs(kind claimKind, v any) bool {
	if n, ok := v.(json.Number); ok {
		return kind == claimNumber && n != ""
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return false
		}
		rv = rv.Elem()
	}
	switch kind {
	case claimString:
		return rv.Kind() == reflect.String
	case claimBool:
		return rv.Kind() == reflect.Bool
	case claimNumber:
		return rv.CanInt() || rv.CanUint() || rv.CanFloat()
	case claimObject:
		if rv.Kind() == reflect.Map {
			return rv.Type().Key().Kind() == reflect.String
		}
		if rv.Kind() != reflect.Struct {
			return false
		}
		switch rv.Interface().(type) {
		case json.Marshaler, encoding.TextMarshaler:
			return false
		}
		return true
	}
	return false
}
