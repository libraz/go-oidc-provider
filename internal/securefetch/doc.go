// Package securefetch hosts the hardened HTTP client envelope every
// outbound RP-controlled fetcher in the OP shares. The package layers
// on top of internal/netsec: netsec owns the SSRF deny-list, the dial-time
// gate and the response-header cap; this package adds the response-side
// controls — body cap, accepted content-type list, status check, redirect
// refusal — and packages the whole envelope behind a single [*Client].
//
// # Why a shared envelope
//
// The OP reaches RP-controlled URLs from several independent paths. Each
// needs the same six steps, and one envelope keeps them from drifting:
//
//  1. URL-time SSRF gate via [netsec.AssertSafeURL].
//  2. Dial-time SSRF gate via [netsec.NewHTTPClient].
//  3. Status check (2xx required).
//  4. Optional content-type allow-list.
//  5. Body cap via [io.LimitReader].
//  6. One deadline for the whole fetch, body included.
//
// # Per-site differences
//
// The call sites use different bodies, methods, and response
// shapes. The envelope captures the security-relevant invariants in
// [Policy] and exposes [Client.Get] and [Client.Post] as the request
// constructors; per-site logic (caching, ETag revalidation,
// singleflight collapsing, hash-based change detection) stays at the
// call site so the consolidation does not obscure the protocol-level
// behaviour each fetcher implements.
//
// # Cache and singleflight
//
// The package intentionally does NOT host a shared cache. The fetchers
// cache different shapes (parsed JWKS, URI lists with hashes, nothing at
// all) under different invalidation rules, so protocol-specific cache
// policy stays in each fetcher. What they share, the bounded TTL/LRU,
// singleflight, negative caching and the process-wide load gate, lives in
// internal/remotecache.
package securefetch
