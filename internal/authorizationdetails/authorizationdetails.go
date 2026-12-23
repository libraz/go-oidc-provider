// Package authorizationdetails parses and validates the RFC 9396
// authorization_details request parameter. It owns the structural rules
// (RFC 9396 §2.1: a JSON array of objects, each carrying a non-empty
// string "type"), conservative size limits, and the dispatch to the
// embedder-registered per-type validators. The wire error mapping
// (invalid_authorization_details vs invalid_request) is the calling
// endpoint's responsibility; this package returns typed sentinels.
package authorizationdetails

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Size limits. RFC 9396 leaves authorization_details unbounded, which is a
// denial-of-service surface: a single request could carry megabytes of
// nested JSON. The OP caps both the raw byte length and the element count
// at conservative constants. Making these configurable is deferred until
// an embedder needs it; the defaults comfortably fit realistic payment /
// open-banking payloads.
const (
	// MaxBytes is the largest raw authorization_details JSON the OP
	// decodes. Oversize input is rejected before unmarshalling so a
	// hostile request cannot force a large allocation.
	MaxBytes = 16 * 1024

	// MaxElements is the largest number of elements the array may carry.
	MaxElements = 32
)

// Sentinel errors. Endpoints map every error except [ErrTooLarge] to the
// RFC 9396 §5 wire error invalid_authorization_details; ErrTooLarge maps
// to invalid_request because the request is malformed by size, not by
// content (decision §9②).
var (
	// ErrTooLarge signals the value exceeded [MaxBytes], as sent or with its
	// numbers counted as in [MaxGrantBytes].
	ErrTooLarge = errors.New("authorizationdetails: value exceeds size limit")

	// ErrNotArray signals the value did not decode to a JSON array.
	ErrNotArray = errors.New("authorizationdetails: value is not a JSON array")

	// ErrEmpty signals the array decoded but carried no elements. An
	// authorization_details parameter that is present MUST describe at
	// least one authorization.
	ErrEmpty = errors.New("authorizationdetails: array is empty")

	// ErrTooManyElements signals the array exceeded [MaxElements].
	ErrTooManyElements = errors.New("authorizationdetails: too many elements")

	// ErrElementNotObject signals an array element was not a JSON object.
	ErrElementNotObject = errors.New("authorizationdetails: element is not an object")

	// ErrRepeatedMember signals an object, at any depth, that names one
	// member twice, which two parsers may read differently.
	ErrRepeatedMember = errors.New("authorizationdetails: repeated member name")

	// ErrNumberNotStorable signals a number that not every shipped store
	// returns unchanged. A client that needs more digits sends a string.
	ErrNumberNotStorable = errors.New("authorizationdetails: number out of range or with too many digits")

	// ErrTypeMissing signals an element lacked a non-empty string "type".
	ErrTypeMissing = errors.New("authorizationdetails: element is missing a string \"type\"")

	// ErrUnknownType signals an element named a "type" the OP does not
	// accept (no matching [Validator] registered).
	ErrUnknownType = errors.New("authorizationdetails: unknown authorization details type")
)

// Validator enforces the type-specific shape of one authorization details
// element. The element's "type" member equals the key it is registered
// under; client is the authenticated client. A non-nil return rejects the
// request.
type Validator func(ctx context.Context, el map[string]any, client *store.Client) error

// Check parses raw, enforces the RFC 9396 §2.1 structure and the size
// caps, then dispatches each element to the registered validator for its
// type. On success it returns the decoded elements in the form of
// [Canonical] (suitable for persisting on the grant); the validators see the
// numbers as the client spelled them. Any failure returns a typed sentinel (or a
// validator's own error wrapped with the offending type).
//
// registry maps an accepted "type" identifier to its validator; an element
// whose type is absent from registry yields [ErrUnknownType].
func Check(ctx context.Context, raw string, client *store.Client, registry map[string]Validator) ([]map[string]any, error) {
	elems, err := decodeArray(raw)
	if err != nil {
		return nil, err
	}
	for i, el := range elems {
		if err := validateElement(ctx, i, el, client, registry); err != nil {
			return nil, err
		}
	}
	elems = Canonical(elems)
	if listSize(elems, false) > MaxBytes {
		return nil, ErrTooLarge
	}
	return elems, nil
}

// decodeArray enforces the size caps and the array shape of raw,
// returning the decoded elements or a typed sentinel.
func decodeArray(raw string) ([]map[string]any, error) {
	if len(raw) > MaxBytes {
		return nil, ErrTooLarge
	}
	// Reject trailing garbage; UseNumber preserves number fidelity for
	// the later re-marshal on the token response.
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	var elems []map[string]any
	if err := dec.Decode(&elems); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotArray, err.Error())
	}
	if !httpx.AtEOF(dec) {
		return nil, ErrNotArray
	}
	if elems == nil {
		// A literal JSON null decodes to a nil slice; treat it as a
		// shape error rather than an empty grant.
		return nil, ErrNotArray
	}
	if len(elems) == 0 {
		return nil, ErrEmpty
	}
	if len(elems) > MaxElements {
		return nil, ErrTooManyElements
	}
	if name, repeated := repeatedMember(raw); repeated {
		return nil, fmt.Errorf("%w: %q", ErrRepeatedMember, name)
	}
	return elems, nil
}

// repeatedMember returns the first member name an object in raw carries
// twice, at any depth. raw must already have decoded as JSON, so a token
// error only marks its end.
func repeatedMember(raw string) (string, bool) {
	// open holds one entry per open array or object: the names seen so far,
	// nil for an array.
	var open []map[string]struct{}
	dec := json.NewDecoder(strings.NewReader(raw))
	atName := false // the next string token is a member name
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		name, isString := tok.(string)
		if atName && isString {
			seen := open[len(open)-1]
			if _, dup := seen[name]; dup {
				return name, true
			}
			seen[name] = struct{}{}
			atName = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			open = append(open, map[string]struct{}{})
		case json.Delim('['):
			open = append(open, nil)
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
		// A completed value, or a fresh object, is followed by a name.
		atName = len(open) > 0 && open[len(open)-1] != nil
	}
}

// validateElement enforces the per-element structure (RFC 9396 §2.1) and
// dispatches to the registered validator for the element's type.
func validateElement(ctx context.Context, index int, el map[string]any, client *store.Client, registry map[string]Validator) error {
	if el == nil {
		return fmt.Errorf("%w (index %d)", ErrElementNotObject, index)
	}
	typ, ok := el["type"].(string)
	if !ok || typ == "" {
		return fmt.Errorf("%w (index %d)", ErrTypeMissing, index)
	}
	validate, known := registry[typ]
	if !known {
		return fmt.Errorf("%w: %q", ErrUnknownType, typ)
	}
	if !holdsOnlyStorableNumbers(el) {
		return fmt.Errorf("%w (index %d)", ErrNumberNotStorable, index)
	}
	if err := validate(ctx, el, client); err != nil {
		return fmt.Errorf("authorizationdetails: type %q rejected: %w", typ, err)
	}
	return nil
}

// MaxGrantBytes bounds the authorization_details one grant holds, as JSON. Each
// number counts at the longer of its canonical spelling, which DynamoDB keeps,
// and its spelling without an exponent, which PostgreSQL keeps. "<", ">" and "&"
// count at the six bytes the SQL stores write them in.
// The tightest shipped store takes a 400 KB record; the rest of the grant and
// the store's own encoding need the difference.
const MaxGrantBytes = 256 * 1024

// WithinGrantLimit reports whether elems fits [MaxGrantBytes] beside the
// reserved bytes other members of the grant take.
func WithinGrantLimit(elems []map[string]any, reserved int) bool {
	return listSize(elems, true) <= MaxGrantBytes-reserved
}

// TrimToGrantLimit drops elements from the front of elems until the list is
// within [MaxGrantBytes] beside reserved, as in [WithinGrantLimit], and returns
// the number dropped. An element that keep reports true for stays.
func TrimToGrantLimit(elems []map[string]any, reserved int, keep func(map[string]any) bool) ([]map[string]any, int) {
	size, limit := listSize(elems, true), MaxGrantBytes-reserved
	if size <= limit {
		return elems, 0
	}
	kept := make([]map[string]any, 0, len(elems))
	for _, el := range elems {
		if size > limit && !keep(el) {
			size -= encodedSize(el, true) + len(",")
			continue
		}
		kept = append(kept, el)
	}
	return kept, len(elems) - len(kept)
}

// listSize is the length of elems as a JSON array, see [encodedSize].
func listSize(elems []map[string]any, escapeHTML bool) int {
	size := len("[]") + max(len(elems)-1, 0)
	for _, el := range elems {
		size += encodedSize(el, escapeHTML)
	}
	return size
}

// encodedSize is the length of el as JSON with its numbers counted as in
// [MaxGrantBytes]. Elements come from JSON, so they always encode.
func encodedSize(el map[string]any, escapeHTML bool) int {
	var b bytes.Buffer
	var expansion int64
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(canonical(el, &expansion)); err != nil {
		return 0
	}
	return b.Len() - 1 + int(expansion) // Encode ends in a newline.
}
