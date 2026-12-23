// Package oidcredis is the Redis storage adapter for go-oidc-provider. It
// is published as a sub-module so its single client dependency
// (github.com/redis/go-redis/v9) does not bleed into the host module's
// go.sum.
//
// # Scope
//
// The adapter implements only the volatile, non-transactional substores
// that benefit from a fast in-memory tier with native TTL semantics:
//
//   - [github.com/libraz/go-oidc-provider/op/store.ConsumedJTIStore] — DPoP
//     and private_key_jwt replay protection. Every protected request runs
//     a small Lua script (EVALSHA, falling back to EVAL) against the jti
//     key. A bare SETNX cannot express it: taking over a marker whose own
//     recorded expiry has passed is a decision about the stored value,
//     and reading that value before writing would reopen the race SETNX
//     exists to close. Unlike the other two substores below, this one is
//     not eviction-tolerant: run it on a noeviction instance, or route it
//     to a durable backend instead (see [Store.ConsumedJTIs]).
//   - [github.com/libraz/go-oidc-provider/op/store.InteractionStore] —
//     short-lived UI state surviving redirects across login / consent /
//     step-up screens.
//   - [github.com/libraz/go-oidc-provider/op/store.SessionStore] — browser
//     session state with Redis TTL. It is intentionally non-transactional:
//     compose it with a durable backend for grants and credentials.
//
// The adapter additionally implements
// [github.com/libraz/go-oidc-provider/op/store.MetadataStore], which does
// not fit the volatile pattern: it holds construction-time decisions that
// must survive every restart, so its hash carries no TTL. See the godoc on
// [Store.Metadata] for the eviction-policy consequence.
//
// It also provides [Store.DPoPNonceSource], an op.DPoPNonceSource whose
// nonces are shared by every replica of an OP (RFC 9449 §8 and §9). The
// state is one small key under the store's prefix and lives for a few
// rotation intervals; see [DPoPNonceSource] for the failure and eviction
// behaviour. Wiring, with the same store the other substores use:
//
//	nonces, err := store.DPoPNonceSource(time.Minute,
//		oidcredis.WithDPoPNonceLogger(logger))
//	if err != nil {
//		return err
//	}
//	provider, err := op.New( /* ... */ , op.WithDPoPNonceSource(nonces))
//
// The transactional cluster substores (composite.TxClusterKinds —
// AuthorizationCodes, RefreshTokens, Grants, PushedAuthRequests,
// AccessTokens, OpaqueAccessTokens, GrantRevocations) and the long-lived
// substores (Clients, IATs, RATs) are deliberately out of scope.
// The first-cut canonical deployment is therefore SQL durable + Redis
// volatile, composed through
// [github.com/libraz/go-oidc-provider/op/storeadapter/composite] —
// example 09-redis-volatile demonstrates the wiring end-to-end. Direct
// use of the [Store] without composite is not supported: every
// out-of-scope substore accessor returns nil. For feature-gated substores
// (AccessTokens, GrantRevocations, DeviceCodes, CIBARequests, IATs, RATs)
// op.New rejects that nil at construction time when the matching feature
// is enabled, so misconfiguration surfaces loudly rather than silently
// corrupting state; the composite layer routes those accessors to the
// durable backend before they ever reach the OP.
//
// # Server requirements
//
// Redis 7.0 or newer. The session indexes maintain their TTL with
// PEXPIRE ... NX and PEXPIRE ... GT, and both flags were introduced
// in 7.0; on an older server the command is rejected and every session
// write fails.
//
// The credential the adapter authenticates with needs more than the
// read/write keyspace. An ACL that omits any of these leaves the
// adapter building, connecting, and then failing at runtime on the
// first request that needs the missing command:
//
//   - +@scripting (EVAL / EVALSHA / SCRIPT LOAD) — the replay marker and
//     the interaction compare-and-swap are Lua scripts. Without it every
//     DPoP and private_key_jwt request fails, which is every protected
//     request on a FAPI deployment.
//   - +@string, +@keyspace, +@set, +@hash, +@transaction — SET / GET /
//     DEL / EXPIRE, the chooser-group SADD / SREM / SMEMBERS, the
//     metadata HSET / HGET, and the MULTI / EXEC the session write
//     issues as one transaction.
//   - +@connection — the PING the constructor uses to fail fast on an
//     unreachable or unauthenticated endpoint.
//
// # Commands the client sends twice
//
// The client sends a command again when the connection fails before the
// reply arrives, so a write that took effect can run a second time. A
// replay marker carries an id unique to its Mark call, and the scripts that
// claim, replace or delete a record leave a receipt under "receipt:" for a
// minute. A repeated attempt finds one or the other and reports the first
// attempt's success, rather than a replay or a conflict.
//
// # A server that does not answer
//
// A command already sent ends with the client's read timeout, 5 seconds
// unless the DSN sets read_timeout, and not when the request is cancelled.
//
// # Security defaults
//
// The adapter refuses to start in obviously insecure configurations:
//
//   - TLS is required. The DSN scheme MUST be rediss://. Plaintext
//     redis:// is rejected at construction time. [WithDevModeAllowPlaintext]
//     is the documented escape hatch for local development; it logs a
//     loud warning and is named verbosely on purpose.
//   - Authentication is required. [WithRedisAuth] MUST be supplied
//     unless dev mode is enabled. The adapter does not support anonymous
//     access against production deployments.
//   - DSN parse failures never include the supplied value. Use
//     [RedactedDSN] when an endpoint identifier is needed in an application
//     log; it removes credentials and query parameters and fails closed for
//     malformed input.
//   - Value size is bounded. Interaction and session payloads are the
//     ones an attacker can influence, and their Save calls reject a
//     serialised payload over 64 KiB rather than letting one pin
//     unbounded RAM into the cache. Replay markers need no check to be
//     bounded: their key is always a 64-character digest of the jti and
//     their value is one of two short fixed shapes, neither of which
//     carries caller-supplied bytes.
//   - Keys are namespaced under a fixed "oidc:" prefix. Multiple OPs
//     sharing a Redis instance MUST use the [WithKeyPrefix] override so
//     their keyspaces do not collide.
//
// # Test strategy
//
// Unit tests run in-process and exercise option validation and the
// keying scheme. The testcontainers-gated suite (run with
// `go test -tags=testcontainers ./...`) boots a real Redis 7 container
// with TLS + AUTH and exercises the substores end-to-end against the
// shared contract assertions in
// [github.com/libraz/go-oidc-provider/op/store/contract].
package oidcredis
