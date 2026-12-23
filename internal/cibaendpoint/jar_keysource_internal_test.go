package cibaendpoint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/op/store"
)

type eventSink struct{ events []audit.Event }

func (s *eventSink) Emit(_ context.Context, ev audit.Event) { s.events = append(s.events, ev) }

// requireEvents asserts the names of the raised events, in order, and the
// failure stage of the server_error event among them.
func requireEvents(t *testing.T, sink *eventSink, stage auditevent.FailureStage, names ...string) {
	t.Helper()
	got := make([]string, 0, len(sink.events))
	for _, ev := range sink.events {
		got = append(got, ev.Name)
		if ev.Name == string(auditevent.AuditEndpointServerError) && ev.Extras["failure_stage"] != string(stage) {
			t.Errorf("failure_stage = %v, want %q", ev.Extras["failure_stage"], stage)
		}
	}
	if !slices.Equal(got, names) {
		t.Errorf("events = %v, want %v", got, names)
	}
}

// TestWriteJARError_KeySourceFaultIsServerError pins that a JWKS capacity or
// transient fault during request-object verification answers 503
// server_error and is reported as a failure of the OP, while a client-side
// JAR failure stays a 400 and a rejection.
func TestWriteJARError_KeySourceFaultIsServerError(t *testing.T) {
	t.Parallel()

	fault := fmt.Errorf("%w: %w", jar.ErrKeySourceUnavailable, &rpjwks.TransientError{Cause: rpjwks.ErrOverloaded})
	rec, sink := httptest.NewRecorder(), &eventSink{}
	writeJARError(t.Context(), rec, Deps{Audit: sink}, "rp", "detail", fault)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"error":"server_error"`) {
		t.Fatalf("key-source fault: status=%d body=%s, want 503 server_error", rec.Code, rec.Body.String())
	}
	requireEvents(t, sink, auditevent.StageClientKeysFetch, string(auditevent.AuditEndpointServerError))

	rec, sink = httptest.NewRecorder(), &eventSink{}
	writeJARError(t.Context(), rec, Deps{Audit: sink}, "rp", "detail", jar.ErrSigInvalid)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("signature failure: status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	requireEvents(t, sink, "", ciba.AuditAuthorizationRejected)
}

// TestIDTokenHint_WithoutKeysetIsServerError pins that an OP with no keyset to
// verify a hint under reports its own misconfiguration.
func TestIDTokenHint_WithoutKeysetIsServerError(t *testing.T) {
	t.Parallel()

	rec, sink := httptest.NewRecorder(), &eventSink{}
	if _, ok := verifyIDTokenHint(t.Context(), rec, Deps{Audit: sink}, ciba.HintIDTokenHint, "hint", &store.Client{ID: "rp"}); ok {
		t.Fatal("the hint was accepted without a keyset")
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	requireEvents(t, sink, auditevent.StageConfiguration, ciba.AuditAuthorizationRejected, string(auditevent.AuditEndpointServerError))
}
