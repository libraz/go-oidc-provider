package introspectendpoint

import "github.com/libraz/go-oidc-provider/internal/endpointsupport"

// PreferJWTForTest exposes [endpointsupport.PrefersJWT] to the external _test package so
// the negotiation matrix can be exercised without standing up an HTTP
// server. The helper is test-only and never reaches the public API.
func PreferJWTForTest(accept string) bool { return endpointsupport.PrefersJWT(accept, jwtMediaType) }
