package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

func TestDiscard_DoesNotPanic(t *testing.T) {
	t.Parallel()

	em := audit.Discard()
	em.Emit(context.Background(), audit.Event{Name: "ignored"})
}

func TestOrDiscard(t *testing.T) {
	t.Parallel()

	if audit.OrDiscard(nil) == nil {
		t.Fatal("OrDiscard(nil) returned nil")
	}
	audit.OrDiscard(nil).Emit(context.Background(), audit.Event{Name: "ignored"})
	live := audit.Slog(slog.New(slog.DiscardHandler))
	if got := audit.OrDiscard(live); got != live {
		t.Fatalf("OrDiscard(live) = %v, want the given emitter", got)
	}
}

func TestSlog_NilLoggerCollapsesToDiscard(t *testing.T) {
	t.Parallel()

	em := audit.Slog(nil)
	em.Emit(context.Background(), audit.Event{Name: "ignored"})
}

// TestSlogClock_ReportsAPanicOfItsHandler: the operational log names the event
// and says where the handler panicked, without the text, which quotes data in a
// form no redaction recognises.
func TestSlogClock_ReportsAPanicOfItsHandler(t *testing.T) {
	t.Parallel()

	var operational bytes.Buffer
	em := audit.SlogClock(slog.New(panickingHandler{}), nil, slog.New(slog.NewTextHandler(&operational, nil)))
	em.Emit(context.Background(), audit.Event{Name: "code.issued"})
	assertPanicLine(t, operational.String(), "code.issued")

	audit.SlogClock(slog.New(panickingHandler{}), nil, nil).Emit(context.Background(), audit.Event{Name: "code.issued"})
}

func assertPanicLine(t *testing.T, line, event string) {
	t.Helper()
	for _, want := range []string{"event=" + event, "panic_type=string", "panickingHandler.Handle", "audit_test.go:"} {
		if !strings.Contains(line, want) {
			t.Errorf("operational log = %q, want %q in it", line, want)
		}
	}
	if strings.Contains(line, panicData) {
		t.Errorf("operational log = %q, want nothing of the panic value", line)
	}
}

const panicData = "+81-90-1234"

type panickingHandler struct{}

func (panickingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (panickingHandler) Handle(context.Context, slog.Record) error {
	panic("phone " + panicData)
}

func (panickingHandler) WithAttrs([]slog.Attr) slog.Handler { return panickingHandler{} }

func (panickingHandler) WithGroup(string) slog.Handler { return panickingHandler{} }

func TestSlog_EmitsCanonicalFields(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	em := audit.Slog(logger)

	em.Emit(context.Background(), audit.Event{
		Name:      "login.success",
		Message:   "user signed in",
		ActorID:   "user-123",
		ClientID:  "spa-mainapp",
		SessionID: "sess-abc",
		RequestID: "req-xyz",
		IP:        "192.0.2.10",
		UserAgent: "Mozilla/5.0",
		Extras: map[string]any{
			"authenticator": "passkey",
			"aal":           "AAL2",
		},
	})

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}

	if got := rec["audit"]; got != "true" {
		t.Fatalf("audit attr = %v, want true", got)
	}
	if got := rec["event"]; got != "login.success" {
		t.Fatalf("event = %v, want login.success", got)
	}
	if got := rec["actor_id"]; got != "user-123" {
		t.Fatalf("actor_id = %v", got)
	}
	if got := rec["client_id"]; got != "spa-mainapp" {
		t.Fatalf("client_id = %v", got)
	}
	if got := rec["session_id"]; got != "sess-abc" {
		t.Fatalf("session_id = %v", got)
	}
	if got := rec["request_id"]; got != "req-xyz" {
		t.Fatalf("request_id = %v", got)
	}
	if got := rec["msg"]; got != "user signed in" {
		t.Fatalf("msg = %v", got)
	}
	extras, ok := rec["extras"].(map[string]any)
	if !ok {
		t.Fatalf("extras group missing or wrong type: %T", rec["extras"])
	}
	if extras["authenticator"] != "passkey" {
		t.Fatalf("extras.authenticator = %v", extras["authenticator"])
	}
	if extras["aal"] != "AAL2" {
		t.Fatalf("extras.aal = %v", extras["aal"])
	}
}

func TestSlog_OmitsEmptyCanonicalFields(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	em := audit.Slog(logger)

	em.Emit(context.Background(), audit.Event{
		Name:    "code.issued",
		Message: "auth code minted",
	})

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}

	for _, key := range []string{"actor_id", "client_id", "session_id", "request_id", "ip", "user_agent", "tag", "extras"} {
		if _, present := rec[key]; present {
			t.Fatalf("expected %s to be omitted, got %v", key, rec[key])
		}
	}
}

// TestSlog_RedactsExtrasWithoutWrapper pins M-AUDIT: the slog emitter
// masks sensitive extras keys via [redact.IsSensitive] before handing
// them to slog.Any, so an embedder that wires a plain slog.JSONHandler
// (without [redact.WrapHandler]) still cannot leak refresh tokens or
// client secrets that flowed through the audit pipeline.
//
// Tracks: CVE-2026-55221 — codes and tokens were written to event logs
// in redeemable form. The authorization-code half of the same class is
// pinned by TestEndToEnd_AuditNeverCarriesRawAuthorizationCode.
func TestSlog_RedactsExtrasWithoutWrapper(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	// Deliberately bare handler — no redact wrapper.
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	em := audit.Slog(logger)

	//nolint:gosec // test fixture; the literal values ARE the assertion targets the redactor must mask.
	em.Emit(context.Background(), audit.Event{
		Name: "token.refreshed",
		Extras: map[string]any{
			"client_id":         "spa",
			"refresh_token":     "shh-its-a-secret",
			"new_refresh_token": "shh-also-a-secret",
			"password_hash":     "$argon2id$...",
		},
	})

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}
	extras, ok := rec["extras"].(map[string]any)
	if !ok {
		t.Fatalf("extras group missing: %T", rec["extras"])
	}
	if extras["client_id"] != "spa" {
		t.Errorf("client_id should be unredacted, got %v", extras["client_id"])
	}
	for _, key := range []string{"refresh_token", "new_refresh_token", "password_hash"} {
		if got := extras[key]; got != "[REDACTED]" {
			t.Errorf("extras[%q]=%v want [REDACTED]", key, got)
		}
	}
}

func TestSlog_MasksFreeformStringExtras(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	em := audit.Slog(logger)

	em.Emit(context.Background(), audit.Event{
		Name: "token.refresh_replay_detected",
		Extras: map[string]any{
			"error": "refresh failed: refresh_token=rt-secret&client_id=client-1",
		},
	})

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}
	extras, ok := rec["extras"].(map[string]any)
	if !ok {
		t.Fatalf("extras group missing: %T", rec["extras"])
	}
	if got, want := extras["error"], "refresh failed: refresh_token=[REDACTED]&client_id=client-1"; got != want {
		t.Fatalf("extras[error]=%v want %q", got, want)
	}
}

// TestFingerprint_DeterministicAndNonReversible pins the contract
// callers rely on when placing a one-time secret's derived identifier
// into [audit.Event.Extras]: the same input always yields the same
// output (so records can be correlated), distinct inputs yield
// distinct output (no accidental collisions in realistic usage), and
// the digest itself never equals the raw secret it was derived from.
func TestFingerprint_DeterministicAndNonReversible(t *testing.T) {
	t.Parallel()

	const secretA = "authorization-code-value-abc123"
	const secretB = "authorization-code-value-xyz789"

	gotA1 := audit.Fingerprint(secretA)
	gotA2 := audit.Fingerprint(secretA)
	if gotA1 != gotA2 {
		t.Fatalf("Fingerprint not deterministic: %q vs %q", gotA1, gotA2)
	}
	if gotA1 == secretA {
		t.Fatalf("Fingerprint must not equal the raw secret: %q", gotA1)
	}
	if gotB := audit.Fingerprint(secretB); gotB == gotA1 {
		t.Fatalf("Fingerprint collided for distinct inputs: %q", gotB)
	}
	if len(gotA1) != 16 {
		t.Fatalf("Fingerprint length = %d, want 16 (8 hex-encoded bytes)", len(gotA1))
	}
}

func TestSlog_LevelMapping(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		lvl  audit.Level
		want string
	}{
		{"info", audit.LevelInfo, "INFO"},
		{"warn", audit.LevelWarn, "WARN"},
		{"error", audit.LevelError, "ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			em := audit.Slog(logger)
			em.Emit(context.Background(), audit.Event{Name: "x", Level: tc.lvl})

			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got := rec["level"]; got != tc.want {
				t.Fatalf("level = %v, want %s", got, tc.want)
			}
		})
	}
}

// TestSlogClock_StampsTheRecordFromTheInjectedClock is the assertion
// the emitter exists to satisfy: the timestamp on an audit record has
// to come from the same clock as the "iat" / "exp" of the tokens the
// record describes.
//
// The record is written through slog, whose own logging calls read the
// wall clock, so this is not something the emitter gets for free — it
// held for no record before the emitter began building the record
// itself. A fixed instant far from now is what tells the two apart.
func TestSlogClock_StampsTheRecordFromTheInjectedClock(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2020, time.March, 14, 1, 59, 26, 0, time.UTC)
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	em := audit.SlogClock(logger, timex.ClockFunc(func() time.Time { return fixed }), nil)

	em.Emit(context.Background(), audit.Event{Name: "token.issued", Message: "token issued"})

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}
	raw, ok := rec[slog.TimeKey].(string)
	if !ok {
		t.Fatalf("record carries no %q: %s", slog.TimeKey, buf.String())
	}
	got, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	if !got.Equal(fixed) {
		t.Errorf("record time = %s, want %s from the injected clock", got, fixed)
	}
}

// TestSlogClock_NilClockFallsBackToTheSystemClock keeps a construction
// mistake off the HTTP path: the audit emitter is reached from request
// handlers, and a nil-deref there would turn a logging misconfiguration
// into a failed authorization.
func TestSlogClock_NilClockFallsBackToTheSystemClock(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	em := audit.SlogClock(slog.New(slog.NewJSONHandler(&buf, nil)), nil, nil)
	before := time.Now()
	em.Emit(context.Background(), audit.Event{Name: "token.issued"})

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode: %v\n%s", err, buf.String())
	}
	raw, _ := rec[slog.TimeKey].(string)
	got, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	if got.Before(before.Add(-time.Minute)) || got.After(time.Now().Add(time.Minute)) {
		t.Errorf("record time = %s, want an instant from the system clock", got)
	}
}
