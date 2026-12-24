// Package testkit provides drop-in test helpers for code that integrates the
// go-oidc-provider library. It boots a fully wired [op.Provider] over an
// in-memory store, generates a fresh ECDSA P-256 signing key per
// provider, and exposes utilities for fabricating [store.Client] fixtures and
// signing JWTs with the OP's own active key.
//
// The package supplies no signer other than the OP's. Tests that need a
// signature from the other end of the trust relationship — a confidential
// RP's private_key_jwt client assertion, a JAR request object — generate
// their own key and register its public half on the client fixture; see
// [Provider.SignedJWT] for the details.
//
// # Scope
//
// testkit targets two consumers:
//
//   - The library's own integration tests — the package lives next to the
//     code it exercises so test boot-up does not duplicate the
//     option-wiring boilerplate every test file would otherwise need.
//   - Embedding applications — third-party callers get the same helpers
//     under a stable import path so their tests don't have to learn the
//     internal packages or replicate the keyset / store wiring.
//
// # What testkit is NOT
//
// testkit is not a mock: every helper produces a real [op.Provider] backed
// by the real in-memory storeadapter. Tests that mock the OP miss the
// invariants the library enforces; this package gives them no excuse.
//
// # Stability
//
// testkit follows the same versioning policy as the rest of the public
// surface: a minor release may contain a breaking change, which
// CHANGELOG.md marks BREAKING. Helpers that construct an [op.Provider]
// around an experimental option are as experimental as that option — see
// the op package godoc.
package testkit
