package op

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/ssf"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// panickingHandler is a log handler of the embedder that fails on every record.
type panickingHandler struct{ slog.Handler }

func (panickingHandler) Handle(context.Context, slog.Record) error { panic("phone +81-90-1234") }

// TestSSFWorker_AuditHandlerPanicChangesNoOutcome: the handler of
// [WithAuditLogger] loses its records, and a receiver that takes every SET
// still gets its whole share in one round.
func TestSSFWorker_AuditHandlerPanicChangesNoOutcome(t *testing.T) {
	t.Parallel()

	var taken atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		taken.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(receiver.Close)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cookieKey := make([]byte, 32)
	if _, err := rand.Read(cookieKey); err != nil {
		t.Fatalf("generate cookie key: %v", err)
	}
	st := inmem.New()
	var operational bytes.Buffer
	provider, err := New(
		WithIssuer(shutdownFixtureIssuer),
		WithStore(st),
		WithUserStore(st.Users()),
		WithKeyset(Keyset{SigningKey{KeyID: "sig-1", Signer: priv}}),
		WithCookieKeys(cookieKey),
		WithLoginFlow(LoginFlow{Primary: ExternalStep{
			Authenticator: shutdownFixtureAuthenticator{},
			KindLabel:     "fixture.primary",
		}}),
		WithSharedSignals(),
		WithAllowInsecureOutboundForDev(OutboundSharedSignals),
		WithPrometheus(prometheus.NewRegistry()),
		WithLogger(slog.New(slog.NewTextHandler(&operational, nil))),
		WithAuditLogger(slog.New(panickingHandler{slog.NewTextHandler(io.Discard, nil)})),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// The round below is the only one: the loop is stopped first.
	if err := provider.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const clientID, streamID = "receiver", "stream-1"
	if err := st.SSFStreams().Create(t.Context(), &store.SSFStream{
		ID: streamID, ClientID: clientID, Status: store.SSFStreamEnabled,
		Delivery:        store.SSFDelivery{Method: store.SSFDeliveryPush, EndpointURL: receiver.URL},
		EventsDelivered: []string{string(ssf.EventSessionRevoked)},
	}); err != nil {
		t.Fatalf("create stream: %v", err)
	}
	for _, jti := range []string{"jti-1", "jti-2", "jti-3"} {
		claims, err := ssf.BuildClaims(ssf.Claims{
			Issuer: shutdownFixtureIssuer, Audience: clientID, IssuedAt: now, JTI: jti,
			SubjectID: ssf.IssSubSubject(shutdownFixtureIssuer, "alice"), Event: ssf.EventSessionRevoked,
		})
		if err != nil {
			t.Fatalf("BuildClaims: %v", err)
		}
		if err := st.SSFEvents().Enqueue(t.Context(), &store.SSFEvent{
			JTI: jti, StreamID: streamID, Kind: store.SSFEventKindEvent, Delivery: store.SSFDeliveryPush,
			Claims: claims, NextAttemptAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
	}

	if n, _, err := provider.cfg.ssfWorker.RunOnce(t.Context(), now); err != nil || n != 3 {
		t.Fatalf("RunOnce = %d, %v, want 3", n, err)
	}
	if n := taken.Load(); n != 3 {
		t.Errorf("%d SETs delivered in the round, want 3", n)
	}
	log := operational.String()
	if n := strings.Count(log, "event="+string(auditevent.AuditSSFPushDelivered)); n != 3 {
		t.Errorf("%d reports of a lost ssf.push_delivered record, want 3:\n%s", n, log)
	}
	if strings.Contains(log, "+81-90-1234") {
		t.Errorf("operational log = %q, want nothing of the panic value", log)
	}
}
