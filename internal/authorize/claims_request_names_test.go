package authorize_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// TestParseClaimsRequest_MemberNames pins that the claims parameter is read
// by exact member name and that a repeated one is refused at every level.
func TestParseClaimsRequest_MemberNames(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		`{"id_token":{},"id_token":{"acr":null}}`,
		`{"id_token":{"acr":null,"acr":{"essential":true}}}`,
		`{"id_token":{"sub":{"value":"a","value":"b"}}}`,
	} {
		if _, err := authorize.ParseClaimsRequest(raw); !errors.Is(err, authorize.ErrClaimsRequestInvalid) {
			t.Errorf("%s: err=%v want ErrClaimsRequestInvalid", raw, err)
		}
	}
	got, err := authorize.ParseClaimsRequest(`{"id_token":{"acr":{"ESSENTIAL":true,"Value":"x"}}}`)
	if err != nil {
		t.Fatalf("ParseClaimsRequest: %v", err)
	}
	if spec := got.IDToken["acr"]; spec.Essential || spec.Value != nil {
		t.Errorf("spec=%+v, want members of another case ignored", spec)
	}
}
