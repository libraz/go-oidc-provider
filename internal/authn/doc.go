// Package authn is the user-authenticator orchestration layer of
// go-oidc-provider. [Orchestrator] runs the configured authenticators and
// interactions one step at a time, records each successful factor, and
// aggregates those records into the (acr, amr) pair persisted onto
// [op/store.Session].
//
// This package is distinct from internal/clientauth: clientauth verifies
// the OAuth client at the token endpoint, whereas authn verifies the
// human end-user at the authorization endpoint. The two never share
// types; mixing them would let a client authentication method bleed
// into the id_token's amr claim.
//
// # Building blocks
//
//   - [Orchestrator.Tick] advances one attempt: it returns the prompt to
//     render next or the terminal result.
//   - [Factor] is one successful authentication step (its method, the
//     assurance level it asserts, and whether the authenticator
//     verified the user).
//   - [Aggregate] folds a slice of factors into a single (acr, amr,
//     [op.AAL]) triple, which is what is written onto the session record.
//
// # Subpackages
//
// The per-method primitives live under authn/:
//
//   - internal/authn/totp — RFC 6238 generator and verifier with
//     AES-256-GCM at-rest secret encryption.
//   - internal/authn/recovery — argon2id-hashed single-use recovery
//     codes.
//   - internal/authn/passkey — WebAuthn Level 3 registration and
//     assertion.
//   - internal/authn/password — argon2id and legacy password hashes.
//   - internal/authn/emailotp — emailed one-time codes.
//   - internal/authn/lockout — the failure counter the factors share.
//   - internal/authn/consent and internal/authn/chooser — the built-in
//     interactions, which prove no factor.
//
// Each factor subpackage emits its own per-method record (a [Factor]) when
// a step succeeds; the orchestrator aggregates them through [Aggregate].
package authn
