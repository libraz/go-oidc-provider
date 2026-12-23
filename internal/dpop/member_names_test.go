package dpop //nolint:testpackage // exercises the package-private decodeProofClaims.

import (
	"errors"
	"testing"
)

// TestDecodeProofClaims_MemberNames pins that proof claims are read by exact
// name and never twice, so no other verifier of the proof reads other values.
func TestDecodeProofClaims_MemberNames(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		payload string
		want    error
	}{
		"control":        {`{"jti":"a","htm":"POST","htu":"https://op/token","iat":1700000000}`, nil},
		"repeated jti":   {`{"jti":"a","htm":"POST","htu":"https://op/token","iat":1700000000,"jti":"b"}`, ErrProofMalformed},
		"case variant":   {`{"JTI":"a","htm":"POST","htu":"https://op/token","iat":1700000000}`, ErrProofMissingJTI},
		"unread variant": {`{"jti":"a","htm":"POST","htu":"https://op/token","iat":1700000000,"Jti":"b"}`, nil},
		"numeric nonce":  {`{"jti":"a","htm":"POST","htu":"https://op/token","iat":1700000000,"nonce":1}`, ErrProofMalformed},
		"trailing data":  {`{"jti":"a","htm":"POST","htu":"https://op/token","iat":1700000000}{}`, ErrProofMalformed},
	} {
		c, err := decodeProofClaims([]byte(tc.payload))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err=%v want %v", name, err, tc.want)
		}
		if err == nil && c.JTI != "a" {
			t.Errorf("%s: jti=%q want a", name, c.JTI)
		}
	}
}
