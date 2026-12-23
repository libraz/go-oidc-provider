package rs_test

import (
	"net/http"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op/rs"
)

// TestVerifier_IntrospectionJWTClaimNamesAreExact: an RFC 9701 response is
// checked by the claims it names exactly, not by their case variants.
func TestVerifier_IntrospectionJWTClaimNamesAreExact(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	s := newIntrospectionServer(t, f.ks)
	s.answer = func(*http.Request) (string, string) {
		claims := map[string]any{
			"ISS": s.srv.URL, "AUD": "rs", "iat": testNow.Unix(), "token_introspection": activeResponse(s.srv.URL),
		}
		return "application/token-introspection+jwt", signJWS(t, josev4.ES256, f.key, primaryKID, "token-introspection+jwt", claims)
	}
	_, err := s.verifier(t, f.clock, rs.IntrospectionConfig{ClientSecret: "rs-secret"}).Verify(newRequest(t, "Bearer", "opaque-token"))
	wantError(t, err, http.StatusServiceUnavailable, "")
}
