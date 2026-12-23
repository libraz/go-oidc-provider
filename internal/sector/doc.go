// Package sector resolves and validates OpenID Connect Core 1.0 §5
// sector_identifier_uri references for the pairwise subject strategy
// (op.WithPairwiseSubject / op/subject.Pairwise).
//
// # Two-stage role
//
// Pairwise subject derivation needs only a host at runtime: that of
// sector_identifier_uri, or without one the single host the client's
// redirect URIs share ([RedirectHost]). Either is a pure URL parse, done in
// the op/subject sub-package. The fetch this package
// implements happens at a different stage: dynamic client
// registration (RFC 7591 §2 / OpenID Connect Discovery 1.0 §5)
// requires the OP to confirm the RP actually controls the named
// sector before subjects are minted under it. The Resolver fetches
// the document, verifies it is a JSON array of strings, and reports
// whether every redirect URI the client registered appears in the
// array. A success is cached for 24 hours. A cached document that does not
// list a redirect URI is read again, at most once per negative-cache
// interval, so an RP that just listed the URI is not refused until the
// entry expires. Fetch and parse failures are cached for five seconds, so a
// burst cannot amplify into one outbound request per registration; a
// refusal for want of fetch capacity is not cached.
//
// Positive and negative entries share a 256-URL LRU budget. Expired entries
// are physically removed, and concurrent fetches for one URL collapse onto a
// single outbound request.
//
// # SSRF posture
//
// The fetcher consolidates its SSRF gate in internal/netsec: the
// deny-list (loopback / link-local / RFC 1918 / IPv6 ULA / cloud
// metadata) and the hardened [*http.Client] (re-checking the
// kernel-resolved address at dial time to defeat DNS rebinding) are
// shared with the JAR JWKS fetcher and the back-channel logout
// deliverer. The package adds https-only scheme pinning, no
// redirects, a 64 KiB body cap, and a 5 s request timeout on top of
// that base. Embedders fronting their RPs behind private DNS opt in
// via [AllowPrivateNetwork]; cloud-metadata IPs remain
// rejected even when the opt-in is set.
//
// # Cache poisoning protection
//
// Each entry records a SHA-256 hash of the canonicalised redirect URI list.
// When an expired entry is fetched again and the list differs, that one
// call fails with [ErrSectorContentChanged] rather than silently switching
// the trusted set. The next call adopts the new list, so a legitimate
// change needs no operator action.
package sector
