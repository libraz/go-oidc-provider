// Package rs verifies the access tokens an OAuth 2.0 resource server
// receives and answers a failed request with the challenge the
// specifications prescribe. It is the resource-server counterpart of the
// op package: op issues tokens, rs checks them.
//
// The package has two layers. A [Verifier] built by [New] turns an
// [*http.Request] into a verified [*Token] or an [*Error]; code that does
// not sit behind net/http calls it directly. [Verifier.Middleware] wraps a
// handler with that check plus the [Requirement] values (scope, acr,
// max_age) the route needs, writes the RFC 6750 §3 / RFC 9449 §7.1 /
// RFC 9470 §3 WWW-Authenticate challenge on failure, and hands the token
// to the next handler through [FromContext].
//
// What is checked:
//
//   - JWT access tokens (RFC 9068 §4): the typ header ("at+jwt" or
//     "application/at+jwt"), the signature against the issuer's JWK Set,
//     the required claims, iss, aud, exp and iat, and nbf when the token
//     carries one. The JWS alg must be one
//     of RS256, PS256, ES256 and EdDSA and, when the JWK declares an alg,
//     equal to it; "none" and the HMAC family are never accepted.
//   - Opaque access tokens, through RFC 7662 introspection when
//     [Config.Introspection] is set. The resource server authenticates
//     with client_secret_basic, private_key_jwt (RFC 7523) or mutual TLS
//     (RFC 8705); a FAPI 2.0 OP accepts only the latter two. An RFC 9701
//     JWT response is verified against the issuer's JWK Set, and must
//     name the issuer and the introspecting client, before its
//     token_introspection member is read like a JSON response.
//   - Sender constraints: a token whose cnf carries "jkt" must arrive under
//     the DPoP scheme with a valid proof for the same key (RFC 9449 §7); a
//     token whose cnf carries "x5t#S256" must arrive over a connection
//     presenting the bound certificate (RFC 8705 §3). The cnf of an
//     introspection response is enforced exactly like the cnf of a JWT.
//
// [Config.MTLSProxy] follows the rules of [op.WithMTLSProxy], with three
// differences:
//
//   - The list of trusted proxies must be given. There is no
//     [op.WithTrustedProxies] to fall back to.
//   - There is no counterpart of [op.WithMTLSRootCAs]. A certificate is only
//     compared with the thumbprint in the token, never used to authenticate a
//     client, so its chain is not checked.
//   - X-Forwarded-Host and X-Forwarded-Proto are not read, from any peer.
//     [Verifier.Verify] says what to restore for the DPoP htu check.
//
// What is not done: issuing DPoP nonces, caching introspection results,
// and retrying a step-up challenge on the client's behalf.
//
// Every outbound fetch (discovery, JWK Set, introspection) goes through
// the library's SSRF-hardened client: https is required, redirects are
// never followed, responses are size-capped, and private addresses are
// refused. [Config.AllowPrivateNetwork] admits private addresses, and
// plain http to a loopback IP literal for local development.
package rs
