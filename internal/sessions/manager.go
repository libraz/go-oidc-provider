package sessions

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// IDLength is the byte length of randomly-generated chooser_group_id and
// session_id values. 16 bytes (128 bits) is well above the birthday bound
// for the lifetime of a single OP deployment; the values are never reused.
const IDLength = 16

// IdleTTLDefault is the default idle lifetime applied to session records
// when no override is configured (14 days for the __Host-oidc_session
// cookie). The canonical value lives in [timex.SessionIdleTTLDefault];
// this name is preserved so internal callers and tests retain the
// session-domain-specific spelling.
const IdleTTLDefault = timex.SessionIdleTTLDefault

// ErrCurrentSessionExpired is returned by [Manager.Resolve] when the cookie
// successfully decrypts but the referenced session has expired or been
// deleted. The browser counts as signed out.
var ErrCurrentSessionExpired = errors.New("sessions: current session expired")

// AbsoluteTTLDefault is the default cap on a session's total wall-clock
// lifetime. Idle activity refreshes ExpiresAt up to this bound; once
// CreatedAt + AbsoluteTTLDefault is in the past the session is considered
// expired and the next [Manager.Touch] tears it down. The canonical
// value lives in [timex.SessionAbsoluteTTLDefault]; this name is
// preserved so internal callers and tests retain the
// session-domain-specific spelling.
const AbsoluteTTLDefault = timex.SessionAbsoluteTTLDefault

// Manager orchestrates the SessionStore + cookie codec + clock. It owns the
// chooser-group lifecycle without exposing the raw [*store.Session] type to
// the HTTP layer.
//
// A Manager is immutable after construction and safe for concurrent use.
type Manager struct {
	codec       *Codec
	store       store.SessionStore
	clock       func() time.Time
	idleTTL     time.Duration
	absoluteTTL time.Duration
}

// Config is the parameter bundle for [NewManager]. It exists to keep the
// function signature small and to allow zero-value defaults for IdleTTL.
type Config struct {
	// Codec is the session cookie codec; required.
	Codec *Codec

	// Store is the SessionStore backing the chooser group; required.
	Store store.SessionStore

	// Clock returns the current wall-clock time. Defaults to [time.Now()]
	// when nil. Tests inject a deterministic clock here.
	Clock func() time.Time

	// IdleTTL is the absolute idle lifetime applied to every session
	// record on creation and refreshed on activity. Defaults to
	// [IdleTTLDefault] when zero.
	IdleTTL time.Duration

	// AbsoluteTTL caps the total lifetime of a session regardless of
	// idle refreshes. A zero value substitutes [AbsoluteTTLDefault]; a
	// negative value disables the cap entirely (legacy behaviour). Once
	// CreatedAt + AbsoluteTTL is in the past, [Manager.Touch] returns
	// [ErrCurrentSessionExpired] and deletes the underlying record so a
	// hijacked cookie cannot be kept alive indefinitely by a busy client.
	AbsoluteTTL time.Duration
}

// NewManager constructs a [Manager] from cfg. It validates that the required
// dependencies are non-nil so a misconfiguration surfaces at startup rather
// than at the first request.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Codec == nil {
		return nil, errors.New("sessions: NewManager requires Codec")
	}
	if cfg.Store == nil {
		return nil, errors.New("sessions: NewManager requires Store")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = timex.SystemClock.Now
	}
	idle := cfg.IdleTTL
	if idle == 0 {
		idle = IdleTTLDefault
	}
	abs := cfg.AbsoluteTTL
	switch {
	case abs == 0:
		abs = AbsoluteTTLDefault
	case abs < 0:
		// Caller explicitly disabled the cap.
		abs = 0
	}
	return &Manager{
		codec:       cfg.Codec,
		store:       cfg.Store,
		clock:       clock,
		idleTTL:     idle,
		absoluteTTL: abs,
	}, nil
}

// Login is the input bundle for [Manager.PlanEstablishment]. The fields
// mirror the [*store.Session] columns the OP populates from the
// authenticator output.
type Login struct {
	// Subject is the OP-internal stable identifier of the authenticated
	// user (not the federated provider's external ID).
	Subject string

	// AuthTime is the wall-clock time at which authentication completed.
	// Copied verbatim into the issued ID Token's auth_time claim.
	AuthTime time.Time

	// AMR lists the authenticator method references used (RFC 8176).
	AMR []string

	// ACR is the authentication context class reference, if any.
	ACR string
}

// Outcome is the result of an [Manager.Establish], [Manager.Switch] or
// [Manager.Rotate] operation: the freshly-minted cookie value, plus the
// underlying chooser_group_id / session_id so the caller can populate audit
// logs.
type Outcome struct {
	// Cookie is the encrypted, base64url-encoded value to place in the
	// __Host-oidc_session cookie.
	Cookie string

	// ChooserGroupID is the (possibly newly created) chooser group ID.
	ChooserGroupID string

	// SessionID is the freshly-issued or newly-active session ID.
	SessionID string
}

// TouchOutcome is the result of refreshing an active session. Cookie is
// sealed with the current session-cookie key and ExpiresAt is the new
// server-side idle expiry, already capped by the configured absolute TTL.
// The HTTP layer uses ExpiresAt to avoid issuing a browser cookie that lives
// past the server-side session's absolute lifetime. UpdatedAt is the exact
// timestamp persisted by the store during the refresh; resumable completion
// intents must carry it forward when Establish validates the full record.
// Session is the record read after the refresh, the one to decide on: another
// request may have written it since the caller resolved its own copy.
type TouchOutcome struct {
	Session   *store.Session
	Cookie    string
	ExpiresAt time.Time
	UpdatedAt time.Time
}

// Active is the resolved view of a session cookie: the validated payload
// plus the live session record fetched from the store.
type Active struct {
	// Payload is the decoded cookie content.
	Payload Payload

	// Session is the SessionStore record for Payload.CurrentSessionID.
	// Always non-nil when [Manager.Resolve] returns nil.
	Session *store.Session
}

// Resolve reads the supplied cookie value, decrypts it, and returns the
// matching live session record. It performs every safety check the cookie
// contract requires: cookie integrity (via the codec), session existence (via the
// store), idle expiry (via Session.ExpiresAt), and chooser-group cross-
// reference (Session.ChooserGroupID must match the cookie).
//
// Both [ErrCookieInvalid] and [ErrCurrentSessionExpired] mean signed out.
// They differ in that the second may be the answer to an older cookie than
// the browser holds by now. All other failures are wrapped store errors.
func (m *Manager) Resolve(ctx context.Context, cookieValue string) (*Active, error) {
	payload, err := m.codec.Decode(cookieValue)
	if err != nil {
		return nil, err
	}
	return m.resolvePayload(ctx, payload)
}

// ResolveSibling loads the live session sessionID from active's chooser
// group and refreshes its idle timer, leaving the browser's current
// selection alone. It reports the errors [Manager.Resolve] does.
func (m *Manager) ResolveSibling(ctx context.Context, active *Active, sessionID string) (*Active, error) {
	payload := Payload{
		ChooserGroupID:   active.Payload.ChooserGroupID,
		CurrentSessionID: sessionID,
		IssuedAt:         active.Payload.IssuedAt,
	}
	// Checked before the touch, which must not extend another group's session.
	if _, err := m.resolvePayload(ctx, payload); err != nil {
		return nil, err
	}
	if err := m.Touch(ctx, sessionID); err != nil {
		return nil, err
	}
	return m.resolvePayload(ctx, payload)
}

// resolvePayload loads the session payload names and checks that it is
// still in payload's chooser group and live.
func (m *Manager) resolvePayload(ctx context.Context, payload Payload) (*Active, error) {
	sess, err := m.findSession(ctx, payload.CurrentSessionID)
	if err != nil {
		return nil, err
	}
	if sess.ChooserGroupID != payload.ChooserGroupID {
		// Cookie references a session that was reassigned to another
		// chooser group — treat as tampered.
		return nil, ErrCookieInvalid
	}
	return &Active{Payload: payload, Session: sess}, nil
}

// honoured reports whether sess still signs its subject in at now. One stored
// for a subject no sign-in accepts any more counts as expired.
func honoured(sess *store.Session, now time.Time) bool {
	return !timex.Expired(sess.ExpiresAt, now) && identifier.Acceptable(sess.Subject)
}

// liveSessions returns the rows that are [honoured], dropping nil ones. It
// leaves rows itself untouched.
func (m *Manager) liveSessions(rows []*store.Session) []*store.Session {
	now := m.clock()
	return slices.DeleteFunc(slices.Clone(rows), func(s *store.Session) bool {
		return s == nil || !honoured(s, now)
	})
}

// unexpired is [Manager.liveSessions] judging the lifetime alone.
func (m *Manager) unexpired(rows []*store.Session) []*store.Session {
	now := m.clock()
	return slices.DeleteFunc(slices.Clone(rows), func(s *store.Session) bool {
		return s == nil || timex.Expired(s.ExpiresAt, now)
	})
}

// findSession reads one live session record. A row that is not [honoured] is
// a missing one, whether or not the store still returns it.
func (m *Manager) findSession(ctx context.Context, id string) (*store.Session, error) {
	sess, err := m.findSessionRow(ctx, id)
	if err != nil {
		return nil, err
	}
	if !honoured(sess, m.clock()) {
		return nil, ErrCurrentSessionExpired
	}
	return sess, nil
}

// findSessionRow reads one session record, live or not, and normalises the
// lookup outcome the manager's read paths share: a missing row becomes
// [ErrCurrentSessionExpired] so the caller treats the browser as signed out, and any other
// backend failure is wrapped.
//
// A nil record returned alongside a nil error violates the store contract. It
// is folded into the same expired signal rather than dereferenced: a backend
// that cannot produce the record has not proven the cookie still names a live
// session, and the caller's existing branch already handles that.
//
// So is the record of another id, see [lookup.Exact].
func (m *Manager) findSessionRow(ctx context.Context, id string) (*store.Session, error) {
	sess, err := lookup.Exact(ctx, id, m.store.Find, func(s *store.Session) string { return s.ID })
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrCurrentSessionExpired
		}
		return nil, fmt.Errorf("sessions: find: %w", err)
	}
	return sess, nil
}

// Touch refreshes the active session's idle timer to now + idleTTL. It is
// a no-op when [Manager.Resolve] has already failed; callers should only
// invoke Touch after a successful Resolve.
//
// When an absolute TTL is configured and the session's CreatedAt is older
// than the cap, Touch deletes the record and returns [ErrCurrentSessionExpired]
// so the caller treats the browser as signed out. The deletion is best-effort: a delete
// failure is wrapped and returned but the absolute-expiry signal still wins
// — a backend hiccup must not silently keep an over-aged session alive.
//
// [store.ErrConflict] says that another request has just written the session.
// Touch then succeeds without extending it when it is still live. The caller
// must read the record again: its own copy is older than that write.
func (m *Manager) Touch(ctx context.Context, sessionID string) error {
	now := m.clock().UTC()
	// Live or not: a row at its absolute cap still has to be deleted below.
	sess, err := m.findSessionRow(ctx, sessionID)
	if err != nil {
		return err
	}
	expiresAt := now.Add(m.idleTTL)
	if m.absoluteTTL > 0 {
		absoluteExpiry := sess.CreatedAt.UTC().Add(m.absoluteTTL)
		// The absolute cap applies to the refreshed expiry too. At the
		// cap itself there is no remaining lifetime, so retire the row
		// before touching it rather than granting one final idle window.
		if !absoluteExpiry.After(now) {
			// Best-effort delete: ignore not-found, surface only real errors.
			if derr := m.store.Delete(ctx, sessionID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
				return fmt.Errorf("sessions: delete absolute-expired: %w", derr)
			}
			return ErrCurrentSessionExpired
		}
		if expiresAt.After(absoluteExpiry) {
			expiresAt = absoluteExpiry
		}
	}
	if !honoured(sess, now) {
		return ErrCurrentSessionExpired
	}
	err = m.store.Touch(ctx, sessionID, expiresAt, now)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return ErrCurrentSessionExpired
	case errors.Is(err, store.ErrConflict):
		_, err = m.findSession(ctx, sessionID)
		return err
	default:
		return fmt.Errorf("sessions: touch: %w", err)
	}
}

// TouchAndReissue refreshes active and re-seals its browser cookie with the
// current key. The cookie payload stays the same chooser/current pair, but
// its issuance time and browser Max-Age are renewed by the caller. The
// returned expiry and update timestamp are the values read back after the
// store applies the idle/absolute-TTL calculation.
func (m *Manager) TouchAndReissue(ctx context.Context, active *Active) (TouchOutcome, error) {
	if active == nil || active.Session == nil {
		return TouchOutcome{}, errors.New("sessions: TouchAndReissue requires active session")
	}
	if active.Payload.ChooserGroupID == "" || active.Payload.CurrentSessionID == "" ||
		active.Session.ID != active.Payload.CurrentSessionID ||
		active.Session.ChooserGroupID != active.Payload.ChooserGroupID {
		return TouchOutcome{}, ErrCookieInvalid
	}
	if err := m.Touch(ctx, active.Session.ID); err != nil {
		return TouchOutcome{}, err
	}
	fresh, err := m.resolvePayload(ctx, active.Payload)
	if err != nil {
		return TouchOutcome{}, err
	}
	sess := fresh.Session
	now := m.clock().UTC()
	value, err := m.seal(active.Payload.ChooserGroupID, active.Payload.CurrentSessionID, now.Unix())
	if err != nil {
		return TouchOutcome{}, err
	}
	return TouchOutcome{
		Session:   sess,
		Cookie:    value,
		ExpiresAt: sess.ExpiresAt,
		UpdatedAt: sess.UpdatedAt,
	}, nil
}

// Rotate reissues a fresh session ID for the record currently keyed by
// oldSessionID, returning a new cookie value bound to the same chooser
// group / subject / auth metadata. It is the session-fixation defence for
// re-authentication: the caller invokes Rotate immediately after the user
// proves identity again so any pre-fixation cookie value the attacker may
// have planted becomes useless.
//
// Atomicity: the rotation is implemented as Save(new) + Delete(old)
// without a dedicated store contract, so any [store.SessionStore]
// implementation works. The pair is NOT atomic — between Save(new) and
// Delete(old) two records reference the same Subject / ChooserGroupID,
// and embedders MUST tolerate that transient dual-active window
// (documented on [store.SessionStore]). A concurrent Rotate on the same
// oldSessionID either succeeds with distinct new IDs (both records exist
// briefly until the old is deleted by whichever racer reaches Delete
// first; subsequent Deletes surface [store.ErrNotFound] and are absorbed)
// or fails with a wrapped store error; the function never silently
// produces two cookies pointing at the same SessionID.
//
// On store.ErrNotFound for the lookup the function returns
// [ErrCurrentSessionExpired] so the caller treats the browser as signed out. A delete
// failure on the old record after a successful Save is wrapped: the new
// cookie is already valid, but the operator should investigate the leak.
func (m *Manager) Rotate(ctx context.Context, oldSessionID string) (Outcome, error) {
	if oldSessionID == "" {
		return Outcome{}, errors.New("sessions: Rotate requires oldSessionID")
	}
	sess, err := m.findSession(ctx, oldSessionID)
	if err != nil {
		return Outcome{}, err
	}
	now := m.clock().UTC()
	newID, err := newID()
	if err != nil {
		return Outcome{}, err
	}
	rotated := &store.Session{
		ID:             newID,
		Subject:        sess.Subject,
		AuthTime:       sess.AuthTime,
		AMR:            slices.Clone(sess.AMR),
		ACR:            sess.ACR,
		ChooserGroupID: sess.ChooserGroupID,
		ExpiresAt:      now.Add(m.idleTTL),
		// Preserve the original CreatedAt so the absolute-TTL clock is
		// not reset by a rotation: an attacker who steals a cookie does
		// not gain extra lifetime by triggering a rotation.
		CreatedAt: sess.CreatedAt,
		UpdatedAt: now,
	}
	if err := m.store.Save(ctx, rotated); err != nil {
		return Outcome{}, fmt.Errorf("sessions: save rotated: %w", err)
	}
	if err := m.store.Delete(ctx, oldSessionID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return Outcome{}, fmt.Errorf("sessions: delete old: %w", err)
	}
	value, err := m.seal(sess.ChooserGroupID, newID, now.Unix())
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Cookie: value, ChooserGroupID: sess.ChooserGroupID, SessionID: newID}, nil
}

// seal encodes the chooser/current pair into a browser cookie value
// stamped with issuedAt (Unix seconds).
func (m *Manager) seal(chooserGroupID, currentSessionID string, issuedAt int64) (string, error) {
	return m.codec.Encode(Payload{
		ChooserGroupID:   chooserGroupID,
		CurrentSessionID: currentSessionID,
		IssuedAt:         issuedAt,
	})
}

// Logout deletes the supplied session. It does not clear other accounts in
// the same chooser group; that is [Manager.LogoutAllSnapshot]'s job.
//
// The function is idempotent: deleting an already-removed session returns
// nil so a double-click on "log out" does not produce a 5xx.
func (m *Manager) Logout(ctx context.Context, sessionID string) error {
	err := m.store.Delete(ctx, sessionID)
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return fmt.Errorf("sessions: delete: %w", err)
}

// Switch rebinds the cookie's "current session" to a different account
// already present in the chooser group. It returns an updated cookie value
// without touching the underlying session record (no Touch — Switch is a
// pure UX selection, not authentication activity).
//
// The function fails with [ErrCurrentSessionExpired] when targetSessionID
// either does not exist or has been garbage-collected; the caller should
// clear the cookie or re-render the chooser. It fails with
// [ErrCookieInvalid] when targetSessionID belongs to a different chooser
// group than chooserGroupID — the caller MUST treat this as tampering.
func (m *Manager) Switch(ctx context.Context, chooserGroupID, targetSessionID string) (Outcome, error) {
	if chooserGroupID == "" || targetSessionID == "" {
		return Outcome{}, errors.New("sessions: Switch requires ChooserGroupID and SessionID")
	}
	sess, err := m.findSession(ctx, targetSessionID)
	if err != nil {
		return Outcome{}, err
	}
	if sess.ChooserGroupID != chooserGroupID {
		return Outcome{}, ErrCookieInvalid
	}
	now := m.clock().UTC()
	value, err := m.seal(chooserGroupID, targetSessionID, now.Unix())
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Cookie: value, ChooserGroupID: chooserGroupID, SessionID: targetSessionID}, nil
}

// SessionAuthContext is the authentication context a single session
// recorded at login: the acr / amr / auth_time carried on the session
// record. It is separate from [Account] because acr / amr are
// server-side assurance values the chooser UI must never render, whereas
// [Account] is UI-facing.
type SessionAuthContext struct {
	// Subject is the selected session's authenticated subject.
	Subject string

	// ACR is the session's recorded Authentication Context Class
	// Reference (empty when none was asserted).
	ACR string

	// AMR is a defensive copy of the session's Authentication Methods
	// References (RFC 8176), in recorded order.
	AMR []string

	// AuthTime is the wall-clock time the session authenticated.
	AuthTime time.Time
}

// AuthContext returns the authentication context of the session
// identified by sessionID, validated to belong to chooserGroupID. It
// mirrors [Manager.Switch]'s membership check but reads only the
// auth-context fields instead of rebinding the cookie, so the account
// chooser rebind path can seed a fresh grant / id_token with the chosen
// session's assurance rather than silently downgrading it. A session
// outside the group yields [ErrCookieInvalid]; a garbage-collected
// session yields [ErrCurrentSessionExpired].
func (m *Manager) AuthContext(ctx context.Context, chooserGroupID, sessionID string) (SessionAuthContext, error) {
	if chooserGroupID == "" || sessionID == "" {
		return SessionAuthContext{}, errors.New("sessions: AuthContext requires ChooserGroupID and SessionID")
	}
	sess, err := m.findSession(ctx, sessionID)
	if err != nil {
		return SessionAuthContext{}, err
	}
	if sess.ChooserGroupID != chooserGroupID {
		return SessionAuthContext{}, ErrCookieInvalid
	}
	return SessionAuthContext{
		Subject:  sess.Subject,
		ACR:      sess.ACR,
		AMR:      slices.Clone(sess.AMR),
		AuthTime: sess.AuthTime,
	}, nil
}

// Account is a projection of [store.Session] suitable for rendering the
// account chooser. It deliberately omits internal-only fields like
// ChooserGroupID and ExpiresAt so the UI never accidentally leaks them.
type Account struct {
	// SessionID is the value the chooser passes back to [Manager.Switch]
	// or [Manager.Remove].
	SessionID string

	// Subject is the OP-internal stable identifier of the user; the UI
	// resolves this to a display name via the caller's user lookup.
	Subject string

	// AuthTime is the wall-clock time at which this session authenticated.
	AuthTime time.Time

	// UpdatedAt is the wall-clock time of the most recent activity. The
	// chooser uses this to sort accounts "most recent first".
	UpdatedAt time.Time
}

// Accounts returns every live account in the chooser group, in unspecified
// order. Callers that render the chooser sort by UpdatedAt descending so
// the most recently active account appears first.
func (m *Manager) Accounts(ctx context.Context, chooserGroupID string) ([]Account, error) {
	if chooserGroupID == "" {
		return nil, errors.New("sessions: Accounts requires ChooserGroupID")
	}
	sessions, err := m.listGroup(ctx, chooserGroupID)
	if err != nil {
		return nil, err
	}
	live := m.liveSessions(sessions)
	out := make([]Account, 0, len(live))
	for _, s := range live {
		out = append(out, Account{
			SessionID: s.ID,
			Subject:   s.Subject,
			AuthTime:  s.AuthTime,
			UpdatedAt: s.UpdatedAt,
		})
	}
	return out, nil
}

// Removal describes the post-Remove cookie state. When Remaining is empty
// the chooser group has been fully torn down and the caller MUST clear the
// session cookie. When Cookie is non-empty the cookie's "current session"
// has been rebound to a different account — the caller MUST set the
// returned value as the new cookie payload.
type Removal struct {
	// Cookie is the new cookie value when the removed session was the
	// current account; empty when no rebind was needed.
	Cookie string

	// CurrentSessionID is the new "current" account; empty when the
	// chooser group has been fully torn down.
	CurrentSessionID string

	// ExpiresAt is the server-side expiry of the session Cookie was
	// rebound to; zero when no rebind happened. It travels with Cookie
	// because the HTTP layer may not issue a browser cookie that outlives
	// the session it points at, and the surviving sibling's remaining
	// lifetime is knowable only here.
	ExpiresAt time.Time

	// Remaining is the set of session IDs still in the chooser group
	// after the removal.
	Remaining []string
}

// Remove deletes a single account from the chooser group. When the removed
// session was the cookie's "current" account, Remove rebinds current to the
// most recently active remaining account (sorted by UpdatedAt descending);
// when the group becomes empty the caller MUST clear the cookie.
//
// removeID need not be live — Remove is idempotent for already-deleted
// sessions, mirroring [Manager.Logout].
func (m *Manager) Remove(ctx context.Context, chooserGroupID, currentSessionID, removeID string) (Removal, error) {
	if chooserGroupID == "" || removeID == "" {
		return Removal{}, errors.New("sessions: Remove requires ChooserGroupID and removeID")
	}
	if err := m.checkRemovable(ctx, chooserGroupID, removeID); err != nil {
		return Removal{}, err
	}
	if err := m.store.Delete(ctx, removeID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return Removal{}, fmt.Errorf("sessions: delete: %w", err)
	}
	remaining, err := m.listGroup(ctx, chooserGroupID)
	if err != nil {
		return Removal{}, err
	}
	remaining = m.liveSessions(remaining)
	out := Removal{Remaining: remainingIDs(remaining)}
	if removeID != currentSessionID || len(remaining) == 0 {
		// Either the removed account was not current (no cookie rebind
		// needed) or the chooser is empty (caller clears cookie).
		return out, nil
	}
	next := mostRecent(remaining)
	now := m.clock().UTC()
	value, err := m.seal(chooserGroupID, next.ID, now.Unix())
	if err != nil {
		return Removal{}, err
	}
	out.Cookie = value
	out.CurrentSessionID = next.ID
	out.ExpiresAt = next.ExpiresAt
	return out, nil
}

// checkRemovable refuses the removal of a session of another chooser group. A
// record under another ID is a fault: the delete would end that session. An
// absent one is removable.
func (m *Manager) checkRemovable(ctx context.Context, chooserGroupID, id string) error {
	target, err := m.store.Find(ctx, id)
	if err == nil {
		err = lookup.Verify(target, id, func(s *store.Session) string { return s.ID })
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("sessions: find remove target: %w", err)
	case target != nil && target.ChooserGroupID != chooserGroupID:
		return ErrCookieInvalid
	}
	return nil
}

// SnapshotGroup returns a defensive copy of every session row the store
// holds for a chooser group. It does not judge expiry: a logout has to
// reach a row the read paths already refuse. Callers that need a stable
// logout fan-out must take this snapshot before deleting any row; later
// backend failures cannot erase the identity needed for token revocation or
// Back-Channel Logout delivery.
func (m *Manager) SnapshotGroup(ctx context.Context, chooserGroupID string) ([]*store.Session, error) {
	if chooserGroupID == "" {
		return nil, errors.New("sessions: SnapshotGroup requires ChooserGroupID")
	}
	rows, err := m.listGroup(ctx, chooserGroupID)
	if err != nil {
		return nil, err
	}
	out := make([]*store.Session, 0, len(rows))
	for _, row := range rows {
		out = append(out, cloneSession(row))
	}
	return out, nil
}

// listGroup reads the rows of a chooser group, expired ones included. A row of
// another group is not among them, see [lookup.Filter].
func (m *Manager) listGroup(ctx context.Context, chooserGroupID string) ([]*store.Session, error) {
	rows, err := m.store.ListByChooserGroup(ctx, chooserGroupID)
	if err != nil {
		return nil, fmt.Errorf("sessions: list: %w", err)
	}
	return lookup.Filter(rows, chooserGroupID, func(s *store.Session) string { return s.ChooserGroupID }), nil
}

// ResolveGroup returns the live sessions of the chooser group cookieValue
// names, even when the session it names as current is gone. A logout that
// removed only part of a group is finished through it.
//
//   - [ErrCookieInvalid]: the cookie is empty, does not open, or names a
//     session that now belongs to another group.
//   - Rows and a nil error: these sessions are live. current is the one the
//     cookie names, nil when it is not among them.
//   - No rows and a nil error: nothing in the group is left.
//
// Any other error is a backend failure and proves nothing about the group.
//
// A session [Manager.Resolve] refuses for its subject alone is among the rows:
// it is still stored, so a logout has to be able to remove it.
//
// It writes nothing: no session is extended and no cookie is issued. The rows
// say what to log out. They do not say the browser is signed in as any of
// them; that is [Manager.Resolve]'s answer.
func (m *Manager) ResolveGroup(ctx context.Context, cookieValue string) (current *store.Session, rows []*store.Session, err error) {
	payload, err := m.codec.Decode(cookieValue)
	if err != nil {
		return nil, nil, err
	}
	named, err := m.findSessionRow(ctx, payload.CurrentSessionID)
	if err != nil && !errors.Is(err, ErrCurrentSessionExpired) {
		return nil, nil, err
	}
	if named != nil && named.ChooserGroupID != payload.ChooserGroupID {
		return nil, nil, ErrCookieInvalid
	}
	group, err := m.SnapshotGroup(ctx, payload.ChooserGroupID)
	if err != nil {
		return nil, nil, err
	}
	rows = m.unexpired(group)
	if i := slices.IndexFunc(rows, func(s *store.Session) bool { return s.ID == payload.CurrentSessionID }); i >= 0 {
		current = rows[i]
	}
	return current, rows, nil
}

// LogoutAllSnapshot deletes exactly the rows captured in snapshot. It is
// idempotent and aggregates independent backend failures so one broken row
// cannot prevent the remaining group members from being retired. A partial
// failure is a [*SnapshotLogoutError] naming the rows still live; every
// other row was retired. When the snapshot covers a whole chooser group the
// caller MUST clear the session cookie after a successful return.
func (m *Manager) LogoutAllSnapshot(ctx context.Context, snapshot []*store.Session) error {
	var (
		failed []string
		errs   []error
	)
	for _, sess := range snapshot {
		if sess == nil || sess.ID == "" {
			continue
		}
		if err := m.store.Delete(ctx, sess.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			failed = append(failed, sess.ID)
			errs = append(errs, fmt.Errorf("sessions: delete %s: %w", sess.ID, err))
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return &SnapshotLogoutError{FailedSessionIDs: failed, err: errors.Join(errs...)}
}

// SnapshotLogoutError reports the rows [Manager.LogoutAllSnapshot] could not
// delete. It unwraps to the backend errors.
type SnapshotLogoutError struct {
	// FailedSessionIDs lists the undeleted rows in snapshot order.
	FailedSessionIDs []string

	err error
}

// Error implements error.
func (e *SnapshotLogoutError) Error() string { return e.err.Error() }

// Unwrap returns the joined backend errors.
func (e *SnapshotLogoutError) Unwrap() error { return e.err }

func remainingIDs(sessions []*store.Session) []string {
	out := make([]string, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, s.ID)
	}
	return out
}

// mostRecent returns the session with the latest UpdatedAt. The caller has
// already filtered out empty slices.
func mostRecent(sessions []*store.Session) *store.Session {
	best := sessions[0]
	for _, s := range sessions[1:] {
		if s.UpdatedAt.After(best.UpdatedAt) {
			best = s
		}
	}
	return best
}

// newID generates a base64url-encoded random identifier of [IDLength]
// bytes, suitable for chooser_group_id / session_id values. A
// [crypto/rand] read failure propagates to the caller so the
// in-flight transaction fails closed rather than admitting a
// predictable identifier; see the entropy-failure policy on
// internal/keys for the central
// rule.
func newID() (string, error) {
	return keys.RandomBase64URL(IDLength)
}
