// Package jar implements RFC 9101 "OAuth 2.0 JWT-Secured Authorization
// Request" (JAR). It exposes:
//
//   - [Parse], which splits a compact-serialised JWS into a [Object]
//     (header + payload) without verifying the signature, so the caller
//     can extract "kid" / "alg" before fetching the keyset.
//
//   - [Verifier.Verify], which fetches the client's keyset (via the
//     [JWKSResolver]), verifies the signature, and validates the claims
//     ("iss" == client_id, "aud" == issuer, "exp" present and not past,
//     optional "nbf" / "iat" inside a window).
//
//   - [Merge], which folds a verified request object's claims onto the
//     wire-level [url.Values] under a [MergeMode]: [MergeObjectOnly]
//     (RFC 9101 §6.3) uses the request object's parameters alone, and
//     [MergeOverlay] (OIDC Core 1.0 §6.3.3) lets them override the wire
//     values. In both, "request" / "request_uri" inside the JWT are
//     forbidden and "client_id" MUST agree with the wire value.
//
//   - [Fetcher], the default JWKSResolver's key source. It binds the
//     OP-wide relying-party JWKS fetcher (internal/rpjwks) to this
//     package's error taxonomy, so the hard timeout, the max-body and
//     member caps, the strict content-type check, the SSRF deny-list
//     (loopback / link-local / RFC 1918), and ETag-driven revalidation
//     are the same ones the token endpoint and the outbound-encryption
//     path apply. The deny-list refuses private networks because a
//     client-supplied JWKS URL is attacker-controlled input; only
//     [op.WithAllowPrivateNetwork] with [op.OutboundJWKS] lifts it. A
//     client registered with an inline "jwks" needs no fetch.
//
// The package is consumed from the /authorize handler (request /
// request_uri) and the /par handler (request only). Callers obtain a
// [*Verifier] once at startup and invoke [Verifier.Verify] per request;
// the verifier holds its configuration in immutable fields and is safe
// for concurrent use.
//
// # Algorithm policy
//
// The verifier accepts whichever signing algorithms internal/jose
// admits (currently RS256, PS256, ES256, EdDSA), narrowed by
// [VerifierConfig.AllowedAlgs]; the op layer drops RS256 there under
// the FAPI profiles (FAPI 2.0 Security Profile §5.4.1). Operators may
// narrow further per client via
// [op/store.Client.RequestObjectSigningAlg]. The "none" algorithm and
// the HMAC family are rejected structurally because the input goes
// through internal/jose.ParseSigned, which already enforces the
// project allow-list.
package jar
