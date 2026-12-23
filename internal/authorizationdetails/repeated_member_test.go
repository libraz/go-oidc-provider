package authorizationdetails_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestCheck_RefusesARepeatedMember pins that no object in the document may
// name a member twice: the validator and the consent page would see only the
// last value, while another reader may act on the first.
func TestCheck_RefusesARepeatedMember(t *testing.T) {
	t.Parallel()
	registry := map[string]authorizationdetails.Validator{
		"payment": func(context.Context, map[string]any, *store.Client) error { return nil },
	}
	for _, tc := range []struct {
		name, raw string
		want      error
	}{
		{"top level", `[{"type":"payment","amount":1,"amount":2}]`, authorizationdetails.ErrRepeatedMember},
		{"escaped spelling", `[{"type":"payment","amount":1,"\u0061mount":2}]`, authorizationdetails.ErrRepeatedMember},
		{"nested object", `[{"type":"payment","to":{"iban":"A","iban":"B"}}]`, authorizationdetails.ErrRepeatedMember},
		{"object in nested array", `[{"type":"payment","to":[{"x":[{"a":1,"a":2}]}]}]`, authorizationdetails.ErrRepeatedMember},
		{"second element", `[{"type":"payment"},{"type":"payment","type":"payment"}]`, authorizationdetails.ErrRepeatedMember},
		{"same name in different objects", `[{"type":"payment","a":{"a":{"a":"a"}},"b":["a","a",{"a":1},{"a":1}]},{"type":"payment","a":1}]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := authorizationdetails.Check(t.Context(), tc.raw, &store.Client{ID: "rp"}, registry)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Check: %v, want %v", err, tc.want)
			}
		})
	}
}
