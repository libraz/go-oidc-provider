package revocation_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestJWTAccessTokenRevoked_RowOfAnotherTokenIsAFault: the row of another
// token says nothing about this one, and a live one would hide its revocation.
func TestJWTAccessTokenRevoked_RowOfAnotherTokenIsAFault(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		row                *store.AccessTokenRecord
		revoked, ok, fault bool
	}{
		{"live row of another token", &store.AccessTokenRecord{JTI: "JTI-1"}, false, false, true},
		{"revoked row of another token", &store.AccessTokenRecord{JTI: "JTI-1", Revoked: true}, false, false, true},
		{"its own live row", &store.AccessTokenRecord{JTI: "jti-1"}, false, true, false},
		{"its own revoked row", &store.AccessTokenRecord{JTI: "jti-1", Revoked: true}, true, true, false},
		{"no row", nil, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var fault error
			revoked, ok := revocation.JWTAccessTokenRevoked(t.Context(), revocation.JWTRevocationOpts{
				AccessTokens:       &fakeATRegistry{find: tc.row},
				RevocationStrategy: store.RevocationStrategyJTIRegistry,
				OnStoreFault:       func(err error) { fault = err },
			}, &tokens.AccessTokenClaims{JTI: "jti-1"})
			if revoked != tc.revoked || ok != tc.ok || (fault != nil) != tc.fault {
				t.Errorf("revoked = %v, ok = %v, fault = %v", revoked, ok, fault)
			}
		})
	}
}
