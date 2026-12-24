package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"maps"
	"runtime"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/redact"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

// Level is the audit-record severity. The values mirror the slog
// levels used at log time so a record at [LevelWarn] is emitted as
// a slog warn line.
type Level int

const (
	// LevelInfo records a routine but auditable event (e.g. token
	// issued, consent granted). Most records ride at this level.
	LevelInfo Level = iota

	// LevelWarn flags a security-relevant anomaly that did not
	// outright fail but warrants attention (e.g. expired IAT, refresh
	// replay detected, alg.legacy_used).
	LevelWarn

	// LevelError flags a condition that broke the audit invariant
	// itself (e.g. failed to persist a grant the caller already
	// observed). Rare; reserved for OP internal faults that affect
	// the audit guarantee.
	LevelError
)

// slogLevel maps the audit level onto its slog counterpart. The
// helper centralises the mapping so future levels (e.g. a critical
// bucket) flow through one place.
func (l Level) slogLevel() slog.Level {
	switch l {
	case LevelWarn:
		return slog.LevelWarn
	case LevelError:
		return slog.LevelError
	case LevelInfo:
		fallthrough
	default:
		return slog.LevelInfo
	}
}

// Event is the structural shape every audit record carries. New
// event-specific fields ride in [Event.Extras] so the canonical
// layer stays stable.
type Event struct {
	// Name is the canonical event identifier (e.g. "login.success",
	// "dcr.client.registered"). internal/auditevent owns the closed
	// vocabulary and op/audit.Catalog projects it publicly;
	// handlers MUST select from that list.
	Name string

	// Level is the severity classification. A zero value defaults to
	// [LevelInfo].
	Level Level

	// Message is a short human-readable description for operators.
	// It MUST NOT carry sensitive data — Extras is the place for
	// caller-controlled values, which the redactor sees.
	Message string

	// ActorID identifies the entity that triggered the event. For
	// user-initiated events this is the subject identifier; for
	// client-initiated flows it is the client_id. Empty when the
	// actor cannot yet be determined (e.g. unauthenticated 4xx).
	ActorID string

	// ClientID is the OAuth/OIDC client_id involved in the event,
	// when known. Empty for events that fire before a client is
	// identified (rare; almost all OAuth events resolve a client
	// first).
	ClientID string

	// SessionID is the OP session identifier the event is bound to,
	// when applicable. Empty for events that are not session-scoped
	// (e.g. token introspection).
	SessionID string

	// RequestID is the per-request correlation identifier (typically
	// the X-Request-ID header value). Useful for joining audit
	// records with operational logs.
	RequestID string

	// IP is the client IP observed at the OP edge after trusted-
	// proxy resolution. Empty when proxy resolution is disabled or
	// the request is internal.
	IP string

	// UserAgent is the User-Agent header value as observed at the
	// edge. Empty when the request did not supply one.
	UserAgent string

	// Tag is the IAT operator-supplied identifier for DCR events.
	// Empty for non-DCR events.
	Tag string

	// Extras carries event-specific fields the canonical layer does
	// not name. The map is emitted as a slog group named "extras";
	// keys inside follow the redactor's matching rules so a
	// regression that drops a token here is masked rather than
	// leaking.
	Extras map[string]any

	// Cause is the error behind a failure event. [LogCause] writes it to
	// the operational log; it is never part of the audit record.
	Cause error
}

// Emitter is the audit-sink contract. Handler code calls Emit
// unconditionally; the no-op emitter from [Discard] makes a nil
// guard unnecessary.
type Emitter interface {
	Emit(ctx context.Context, ev Event)
}

// Discard returns an [Emitter] that drops every record. It is the
// default when the embedder did not call op.WithAuditLogger, and the
// right choice in unit tests that do not assert on audit output.
func Discard() Emitter { return discardEmitter{} }

// OrDiscard returns e, or [Discard] when e is nil. Packages whose
// configuration carries an optional [Emitter] resolve it through this
// helper so the nil fallback is written once.
func OrDiscard(e Emitter) Emitter {
	if e == nil {
		return Discard()
	}
	return e
}

// EmitDetached raises ev on e, or on nothing when e is nil, whether or not ctx
// has ended: the request behind a record may be gone before it is written, and
// the section it is about may have run out of time. See [timex.DetachRecord].
func EmitDetached(ctx context.Context, e Emitter, ev Event) {
	ctx, end := timex.DetachRecord(ctx)
	defer end()
	OrDiscard(e).Emit(ctx, ev)
}

type discardEmitter struct{}

// Emit implements [Emitter] as a no-op.
func (discardEmitter) Emit(_ context.Context, _ Event) {}

// Slog returns an [Emitter] that emits each event as a structured
// slog record on logger, timestamped from the system clock. A nil
// logger collapses to [Discard] so the constructor cannot be the cause
// of a downstream nil-deref.
//
// Records are stamped with attribute "audit"="true" so log shippers
// can route audit lines to a dedicated retention bucket without
// parsing the event name. The remaining canonical fields ride as
// top-level attributes; [Event.Extras] is grouped under "extras".
//
// Callers that have a [timex.Clock] MUST use [SlogClock] instead: an
// audit record timestamped from a different clock than the tokens it
// describes cannot be laid alongside them, which is the one thing a
// forensic reconstruction needs the trail for.
func Slog(logger *slog.Logger) Emitter {
	return SlogClock(logger, timex.SystemClock, nil)
}

// SlogClock is [Slog] with the record timestamp sourced from clock.
//
// The timestamp has to be taken here rather than left to the slog
// runtime. [slog.Logger.LogAttrs] stamps the record from the wall
// clock at the moment it is called, so an OP running on an injected
// clock — a test pinning time, a deployment correcting for skew —
// would write audit records on one timeline and the "iat" / "exp" of
// the tokens those records describe on another. The two are only
// useful together.
//
// A nil clock falls back to the system clock rather than panicking:
// the audit path is not where a construction mistake should take down
// an HTTP handler.
//
// A panic of logger's handler loses the record and is reported to
// operational; a nil one reports nothing.
func SlogClock(logger *slog.Logger, clock timex.Clock, operational *slog.Logger) Emitter {
	if logger == nil {
		return Discard()
	}
	return &slogEmitter{logger: logger, clock: timex.OrSystem(clock), operational: operational}
}

// slogEmitter is the production [Emitter]. The struct is intentionally
// minimal — the heavy lifting is in attrsFor — so the wire layout is
// easy to inspect when adding a new canonical field.
type slogEmitter struct {
	logger      *slog.Logger
	clock       timex.Clock
	operational *slog.Logger
}

// Emit implements [Emitter] by routing the event to the underlying
// slog logger at the matching level. The record is constructed with
// [slog.Attr] rather than the variadic any form so the audit attribute
// is always the first key — log shippers that pre-route by leading
// attribute see "audit" up front.
//
// The record is built and handed to the handler directly rather than
// through [slog.Logger.LogAttrs], because LogAttrs is where the
// timestamp would otherwise be read from the wall clock. See
// [SlogClock].
//
// A handler that is not enabled for the event's level short-circuits
// before [attrsFor] runs. Flattening an event is not free — every
// canonical field is appended and every [Event.Extras] value goes
// through the redactor — and handler code emits unconditionally, so a
// deployment that filters audit lines out by level (or leaves the
// logger at its silent default) would otherwise pay for every record
// nothing ever reads.
func (e *slogEmitter) Emit(ctx context.Context, ev Event) {
	defer func() {
		if r := recover(); r != nil {
			_ = panicsafe.Log(ctx, e.operational, "audit record", r, "event", ev.Name)
		}
	}()
	level := ev.Level.slogLevel()
	// Inside the recover so a downstream Enabled that panics is
	// contained on the same terms as a downstream Handle that does.
	if !e.logger.Enabled(ctx, level) {
		return
	}
	// Captured the way slog does it, so a handler configured with
	// AddSource still resolves a call site — Emit's caller, which is
	// the handler code that raised the event.
	var pcs [1]uintptr
	runtime.Callers(2, pcs[:])
	record := slog.NewRecord(e.clock.Now(), level, ev.Message, pcs[0])
	record.AddAttrs(attrsFor(ev)...)
	// Discarded for parity with [slog.Logger], which drops the handler
	// error on every logging call; surfacing it here would make the
	// audit path the one place in the process where a broken sink
	// changes control flow.
	_ = e.logger.Handler().Handle(ctx, record)
}

// attrsFor flattens an [Event] into the slog attribute slice. Empty
// canonical fields are dropped so a record only carries the values
// the caller actually populated; this keeps audit lines compact and
// avoids the noise of `request_id=""` on every record.
func attrsFor(ev Event) []slog.Attr {
	attrs := make([]slog.Attr, 0, 10)
	attrs = append(attrs, slog.String("audit", "true"))
	attrs = append(attrs, slog.String("event", ev.Name))
	attrs = appendIfSet(attrs, "actor_id", ev.ActorID)
	attrs = appendIfSet(attrs, "client_id", ev.ClientID)
	attrs = appendIfSet(attrs, "session_id", ev.SessionID)
	attrs = appendIfSet(attrs, "request_id", ev.RequestID)
	attrs = appendIfSet(attrs, "ip", ev.IP)
	attrs = appendIfSet(attrs, "user_agent", ev.UserAgent)
	attrs = appendIfSet(attrs, "tag", ev.Tag)
	if len(ev.Extras) > 0 {
		extras := make([]slog.Attr, 0, len(ev.Extras))
		for _, k := range slices.Sorted(maps.Keys(ev.Extras)) {
			extras = append(extras, extraAttr(k, ev.Extras[k]))
		}
		attrs = append(attrs, slog.Attr{Key: "extras", Value: slog.GroupValue(extras...)})
	}
	return attrs
}

// extraAttr converts a single Extras key/value pair into a slog
// attribute, masking the value with the redactor sentinel when the key
// (after canonicalisation) names a sensitive attribute. The
// belt-and-braces masking happens regardless of whether the embedder
// wraps their slog handler with [redact.WrapHandler]: an Extras map
// that carries a fresh refresh_token still ships as "[REDACTED]" to
// the underlying handler.
func extraAttr(k string, v any) slog.Attr {
	if redact.IsSensitive(k) {
		return slog.String(k, redact.Sentinel)
	}
	if s, ok := v.(string); ok {
		return slog.String(k, redact.Mask(s))
	}
	return slog.Any(k, v)
}

// appendIfSet appends a string attribute only when value is non-empty.
// The helper keeps attrsFor readable and the wire layout free of
// empty-string attributes.
func appendIfSet(attrs []slog.Attr, key, value string) []slog.Attr {
	if value == "" {
		return attrs
	}
	return append(attrs, slog.String(key, value))
}

// Fingerprint derives a short, non-reversible identifier from a
// one-time secret (an authorization code or refresh token) for use in
// [Event.Extras]. Handlers that need to correlate an audit record with
// the consumed secret MUST call this instead of placing the raw value
// in Extras: the key-name matching in [extraAttr] only protects
// records that flow through this package's own [Slog] emitter, and a
// custom [Emitter] the embedder wires in via op.WithAuditLogger has no
// such guarantee. The digest is truncated to 8 bytes (64 bits), ample
// for audit-trail correlation without keeping a meaningfully
// reversible surface.
func Fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:8])
}
