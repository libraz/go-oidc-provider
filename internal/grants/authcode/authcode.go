// Package authcode implements the authorization_code grant (RFC 6749 §4.1,
// OpenID Connect Core 1.0 §3.1.3).
//
// When the RP presents a code at the token endpoint, the package consumes it
// atomically (replay protection) and verifies the client_id, redirect_uri,
// expiry and PKCE pair. The returned [Exchanged] value carries the fields the
// token endpoint needs to mint access / id / refresh tokens. Codes themselves
// are written by the authorization endpoint.
//
// The package never reads the wall clock directly: callers inject a clock via
// [ExchangerConfig.Clock] so tests can advance time deterministically.
package authcode

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/libraz/go-oidc-provider/internal/pkce"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Sentinel errors. The HTTP layer maps these to OAuth wire codes:
//
//   - ErrCodeMissing, and the [pkce] errors Exchange returns → invalid_grant.
//   - ErrClientMismatch / ErrRedirectURIMismatch → invalid_grant.
//   - ErrCodeReplayed → invalid_grant, plus the caller MUST revoke any
//     refresh tokens that descend from this grant (RFC 6819 §5.2.1.1).
//   - ErrCodeExpired → invalid_grant.
var (
	// ErrCodeMissing indicates the supplied code does not exist (or has
	// already been garbage-collected). Maps to invalid_grant.
	ErrCodeMissing = errors.New("authcode: code does not exist")

	// ErrCodeExpired indicates the code's ExpiresAt is in the past. The
	// store may also surface this as ErrNotFound when it garbage-collects
	// expired rows; both routes converge on invalid_grant.
	ErrCodeExpired = errors.New("authcode: code expired")

	// ErrCodeReplayed indicates the code was already consumed by a prior
	// token exchange. The token endpoint MUST revoke every refresh token
	// descending from this code's grant.
	ErrCodeReplayed = errors.New("authcode: code already consumed")

	// ErrClientMismatch indicates the authenticated client does not match
	// the client_id recorded at issuance.
	ErrClientMismatch = errors.New("authcode: client_id does not match")

	// ErrRedirectURIMismatch indicates the redirect_uri sent at the token
	// endpoint differs from the one presented at issuance (RFC 6749 §4.1.3).
	ErrRedirectURIMismatch = errors.New("authcode: redirect_uri does not match")
)

// ReplayError wraps [ErrCodeReplayed] with the grant id recorded on the
// consumed authorization code. Stores are allowed to hide consumed rows from
// Find, so the token endpoint needs this metadata on the replay error itself
// to run the RFC 6749 §4.1.2 descendant-token revocation cascade.
type ReplayError struct {
	GrantID string
}

func (e *ReplayError) Error() string { return ErrCodeReplayed.Error() }

func (e *ReplayError) Unwrap() error { return ErrCodeReplayed }

// ReplayGrantID extracts the grant id attached to a replay error, if the
// backing store surfaced it during Consume.
func ReplayGrantID(err error) string {
	var replay *ReplayError
	if errors.As(err, &replay) {
		return replay.GrantID
	}
	return ""
}

// Exchanger consumes authorization codes and validates the exchange. It is
// immutable after construction and safe for concurrent use.
type Exchanger struct {
	store store.AuthorizationCodeStore
	clock func() time.Time
}

// ExchangerConfig is the parameter bundle for [NewExchanger].
type ExchangerConfig struct {
	// Store is the substore the exchanger will Consume from; required.
	Store store.AuthorizationCodeStore

	// Clock supplies the current wall-clock time. Defaults to
	// [timex.SystemClock] when nil.
	Clock timex.Clock
}

// NewExchanger constructs an [Exchanger] from cfg.
func NewExchanger(cfg ExchangerConfig) (*Exchanger, error) {
	if cfg.Store == nil {
		return nil, errors.New("authcode: NewExchanger requires Store")
	}
	clock := timex.OrSystem(cfg.Clock).Now
	return &Exchanger{store: cfg.Store, clock: clock}, nil
}

// ExchangeInput is the bundle of fields the token endpoint extracts from a
// "grant_type=authorization_code" request.
type ExchangeInput struct {
	// Code is the authorization_code value the RP presents.
	Code string

	// ClientID is the authenticated client's id (from client authentication
	// or the body's client_id parameter for public clients).
	ClientID string

	// RedirectURI is the redirect_uri parameter the RP sent. Must match
	// the value bound to the code at issuance (RFC 6749 §4.1.3).
	RedirectURI string

	// CodeVerifier is the PKCE verifier from RFC 7636. Required because
	// the OP rejects code issuance without a challenge.
	CodeVerifier string

	// Admit, when non-nil, runs the caller's own gates on the code's
	// projection after the bindings pass. It runs before Consume, so a
	// refusal leaves the code redeemable, and again on the consumed
	// record. A non-nil return refuses the exchange with that error.
	Admit func(*Exchanged) error
}

// Exchanged is the projection of [store.AuthorizationCode] returned to the
// token endpoint after a successful exchange. It omits PKCE / state /
// redirect_uri because the token endpoint does not need to re-emit them.
type Exchanged struct {
	// ClientID is the client_id recorded at issuance, echoed for audit.
	ClientID string

	// Subject is the OP-internal stable identifier of the end-user.
	Subject string

	// GrantID points at the [store.Grant] record that captured the user's
	// consent — the token endpoint uses it to attach the freshly minted
	// refresh token to the same grant.
	GrantID string

	// Scope is the list of scopes the user consented to for this code.
	Scope []string

	// Resource is the RFC 8707 resource indicator the code was bound to.
	// Empty means the authorization request omitted the parameter.
	Resource string

	// Nonce is the nonce parameter the client supplied at the
	// authorization endpoint, copied into the issued ID Token.
	Nonce string

	// DPoPJKT is the SHA-256 thumbprint the client committed to via
	// the RFC 9449 §10 "dpop_jkt" parameter at the authorization
	// endpoint. Empty when no commitment was made. The token endpoint
	// rejects an inbound DPoP proof whose thumbprint does not match a
	// non-empty value here.
	DPoPJKT string

	// HadCodeChallenge reports whether the consumed code carried a
	// PKCE challenge at issuance. The token endpoint consults this to
	// run the RFC 9700 §2.1.1 downgrade guard: a public
	// client whose code was issued without PKCE MUST be rejected at
	// /token as defence-in-depth, regardless of the active profile's
	// PKCE-mandatory posture. Surfacing the bit instead of the raw
	// challenge string keeps the secret in the store while letting
	// the token endpoint observe the boolean fact.
	HadCodeChallenge bool

	// ConsumedAt is the wall-clock time at which the store committed the
	// consumption. It is populated by the store, not the clock injected
	// into the exchanger, so the audit trail reflects the persistence
	// layer's view of "when".
	ConsumedAt time.Time

	// AuthTime, ACR, AMR, AuthorizationDetails and Claims are the
	// per-authorization state recorded on the code; AuthorizationRecorded
	// reports whether they were written (see
	// [store.AuthorizationCode.AuthorizationRecorded]).
	AuthTime              time.Time
	ACR                   string
	AMR                   []string
	AuthorizationDetails  []map[string]any
	Claims                map[string]any
	AuthorizationRecorded bool

	// IssuedAt is the wall-clock time at which the authorization code was
	// first persisted (its [store.AuthorizationCode.CreatedAt]). The token
	// endpoint uses it as the iat for the grant-tombstone mint-refusal
	// probe: a grant tombstoned after the code was issued MUST refuse
	// redemption even when the redemption happens later, so the probe is
	// keyed on the code's issuance instant — not the redemption clock —
	// mirroring the refresh path's use of the consumed token's IssuedAt.
	IssuedAt time.Time
}

// Exchange consumes the code and verifies the bindings recorded at issuance.
// On success the returned [Exchanged] carries the fields the token endpoint
// needs to mint tokens; on failure the returned error matches one of the
// sentinels declared in this package.
//
// The client, redirect_uri and PKCE bindings and [ExchangeInput.Admit] are
// checked against the record from [store.AuthorizationCodeStore.Find] before
// Consume, so a presentation that fails them neither spends the code nor
// locks its bound client out of the redemption.
//
// Replay detection: when the underlying store returns
// [store.ErrAlreadyConsumed], Exchange returns [ErrCodeReplayed]. If the store
// also returns the consumed record, the error carries its GrantID; the token
// endpoint MUST revoke any refresh tokens that descend from this grant. A
// replay whose presentation fails the bindings or Admit on the returned record
// reports that error instead, so it does not arm that revocation.
//
// A caller that hangs up once its client is authenticated does not stop the
// detection of a replay, for [timex.SettleTimeout]. Before that the request
// ends as any abandoned one does and the chain stays alive. Hanging up always
// stops the redemption of an unspent code, which stays redeemable.
//
//nolint:gocognit // Exchange enumerates the code-replay / binding / expiry gates in flat shape; refactor would obscure spec mapping.
func (e *Exchanger) Exchange(ctx context.Context, in ExchangeInput) (*Exchanged, error) {
	if in.Code == "" {
		return nil, ErrCodeMissing
	}
	// A caller that hangs up must not hide a replay, so the calls that cannot
	// spend the code outlive the request. A concurrent second use that read the
	// code as unspent is missed when its caller hangs up inside Consume: were
	// that call detached, a client retrying after a slow store would replay its
	// own code and lose its grant.
	detached, cancel := timex.Linger(ctx, timex.SettleTimeout)
	defer cancel()
	unspent, err := e.preflight(detached, in)
	if err != nil {
		return nil, err
	}
	consumeCtx := detached
	if unspent {
		consumeCtx = ctx
	}
	rec, err := e.consume(consumeCtx, in.Code)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, ErrCodeMissing
		case errors.Is(err, store.ErrAlreadyConsumed):
			if rec == nil {
				return nil, ErrCodeReplayed
			}
			if err := admit(rec, in); err != nil {
				return nil, err
			}
			if rec.GrantID != "" {
				return nil, &ReplayError{GrantID: rec.GrantID}
			}
			return nil, ErrCodeReplayed
		default:
			return nil, fmt.Errorf("authcode: consume: %w", err)
		}
	}
	if rec.ConsumedAt == nil {
		// A well-behaved store always sets ConsumedAt on a successful
		// Consume; treat a missing field as a backend bug.
		return nil, errors.New("authcode: store returned record without ConsumedAt")
	}
	if timex.Expired(rec.ExpiresAt, e.clock()) {
		return nil, ErrCodeExpired
	}
	if err := admit(rec, in); err != nil {
		return nil, err
	}
	return project(rec), nil
}

// preflight runs [admit] on the record before Consume and reports whether the
// code is still unspent. A store that hides the record from Find (unknown,
// expired or already consumed) defers the decision to Consume, which reports
// those states authoritatively.
func (e *Exchanger) preflight(ctx context.Context, in ExchangeInput) (unspent bool, err error) {
	rec, err := e.store.Find(ctx, in.Code)
	switch {
	case errors.Is(err, store.ErrNotFound), err == nil && rec == nil:
		return false, nil
	case err != nil:
		return false, fmt.Errorf("authcode: find: %w", err)
	}
	return rec.ConsumedAt == nil, admit(rec, in)
}

// admit runs [checkBindings] and then the caller's [ExchangeInput.Admit].
func admit(rec *store.AuthorizationCode, in ExchangeInput) error {
	if err := checkBindings(rec, in); err != nil {
		return err
	}
	if in.Admit == nil {
		return nil
	}
	return in.Admit(project(rec))
}

// project returns the [Exchanged] view of rec. ConsumedAt is zero for a
// record that has not been consumed yet.
func project(rec *store.AuthorizationCode) *Exchanged {
	out := &Exchanged{
		ClientID:         rec.ClientID,
		Subject:          rec.Subject,
		GrantID:          rec.GrantID,
		Scope:            append([]string(nil), rec.Scope...),
		Resource:         rec.Resource,
		Nonce:            rec.Nonce,
		DPoPJKT:          rec.DPoPJKT,
		HadCodeChallenge: rec.CodeChallenge != "",
		IssuedAt:         rec.CreatedAt,

		AuthTime:              rec.AuthTime,
		ACR:                   rec.ACR,
		AMR:                   append([]string(nil), rec.AMR...),
		AuthorizationDetails:  rec.AuthorizationDetails,
		Claims:                rec.Claims,
		AuthorizationRecorded: rec.AuthorizationRecorded,
	}
	if rec.ConsumedAt != nil {
		out.ConsumedAt = *rec.ConsumedAt
	}
	return out
}

// checkBindings verifies the client, redirect_uri and PKCE bindings recorded
// at issuance (RFC 6749 §4.1.3, RFC 7636 §4.6).
func checkBindings(rec *store.AuthorizationCode, in ExchangeInput) error {
	if rec.ClientID != in.ClientID {
		return ErrClientMismatch
	}
	if rec.RedirectURI != in.RedirectURI {
		return ErrRedirectURIMismatch
	}
	// PKCE is opt-in. When the issued record carries a challenge the
	// exchange MUST verify against it; when it does not the exchange
	// MUST forbid a code_verifier so a client cannot smuggle one onto
	// a code that was never bound to PKCE.
	if rec.CodeChallenge == "" {
		if in.CodeVerifier != "" {
			return pkce.ErrVerifierMismatch
		}
		return nil
	}
	return pkce.Verify(rec.CodeChallenge, rec.CodeChallengeMethod, in.CodeVerifier)
}

// consume redeems the code and normalises the store-contract violation of a
// nil record returned alongside a nil error onto [store.ErrNotFound]: the
// exchange cannot prove the code was ever issued, so it takes the same path
// an unknown code takes rather than dereferencing the missing record.
func (e *Exchanger) consume(ctx context.Context, code string) (*store.AuthorizationCode, error) {
	rec, err := e.store.Consume(ctx, code)
	if err == nil && rec == nil {
		return nil, store.ErrNotFound
	}
	return rec, err
}
