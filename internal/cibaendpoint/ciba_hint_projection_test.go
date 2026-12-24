package cibaendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

type observingResolver struct {
	calls int
	value string
}

func (r *observingResolver) Resolve(_ context.Context, _ ciba.HintKind, value string) (string, error) {
	r.calls++
	r.value = value
	return value, nil
}

// TestServe_IDTokenHint_SubjectProjection pins that the resolver only
// ever sees an OP-internal subject: a projection that rewrites the
// client's "sub" makes the verified value unusable as one, so the
// request is refused instead of handing the resolver a projected value. A
// projection that fails says nothing about the client: it is a server error
// with its cause in the log, unless the caller gave up.
func TestServe_IDTokenHint_SubjectProjection(t *testing.T) {
	t.Parallel()
	const subject = "user-123"
	clock := fixedClock{now: time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	answers := func(sub string, err error) func(context.Context, string, *store.Client) (string, error) {
		return func(context.Context, string, *store.Client) (string, error) { return sub, err }
	}
	cases := []struct {
		name      string
		projector func(context.Context, string, *store.Client) (string, error)
		want      int
		ctx       context.Context //nolint:containedctx // the context of the request under test.
		cause     string          // of the one log line
	}{
		{name: "no projector", want: http.StatusOK},
		{name: "identity projector", projector: answers(subject, nil), want: http.StatusOK},
		{name: "rewriting projector", projector: answers("gen-"+subject, nil), want: http.StatusBadRequest},
		{name: "failing projector", projector: answers("", errors.New("sector registry unavailable")), want: http.StatusInternalServerError, cause: "sector registry unavailable"},
		{name: "empty projection", projector: answers("", nil), want: http.StatusInternalServerError, cause: "empty subject"},
		{name: "caller left", projector: answers("", context.Canceled), want: http.StatusInternalServerError, ctx: ctx},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			entry, err := keys.GenerateES256("ciba-hint-kid")
			if err != nil {
				t.Fatalf("GenerateES256: %v", err)
			}
			set, err := keys.NewSet([]keys.Entry{entry})
			if err != nil {
				t.Fatalf("NewSet: %v", err)
			}
			hint, err := tokens.SignIDToken(tokens.FromInternalEntry(entry), tokens.IDTokenClaims{
				Issuer:    "https://op.example",
				Subject:   subject,
				Audience:  []string{testClientID},
				IssuedAt:  clock.now.Unix(),
				ExpiresAt: clock.now.Add(time.Minute).Unix(),
			})
			if err != nil {
				t.Fatalf("SignIDToken: %v", err)
			}

			resolver := &observingResolver{}
			deps := newDeps(newTestStore(t, clock), clock)
			deps.Keys = set
			deps.HintResolver = resolver
			deps.SubjectProjector = tc.projector
			var log bytes.Buffer
			events := &captureEmitter{}
			deps.Audit = audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), events)

			req := newRequest(url.Values{
				"scope":         {"openid"},
				"id_token_hint": {hint},
			})
			if tc.ctx != nil {
				req = req.WithContext(tc.ctx)
			}
			rec := httptest.NewRecorder()
			cibaendpoint.Handler(deps).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusOK {
				if resolver.value != subject {
					t.Errorf("resolver saw %q, want %q", resolver.value, subject)
				}
				return
			}
			if resolver.calls != 0 {
				t.Errorf("resolver ran %d times for a refused hint", resolver.calls)
			}
			if tc.want == http.StatusInternalServerError {
				assertProjectionFault(t, rec, events.events, log.String(), tc.cause)
				return
			}
			if got := decodeError(t, rec.Body.Bytes()); got != wireInvalidRequest {
				t.Errorf("error = %q, want %q", got, wireInvalidRequest)
			}
			if !strings.Contains(rec.Body.String(), "login_hint") {
				t.Errorf("body %s must name the supported alternative", rec.Body.String())
			}
		})
	}
}

// assertProjectionFault checks a server error whose cause, if any, one event
// and one log line report. No event may blame the client's registration.
func assertProjectionFault(t *testing.T, rec *httptest.ResponseRecorder, events []audit.Event, log, cause string) {
	t.Helper()
	if got := decodeError(t, rec.Body.Bytes()); got != "server_error" {
		t.Errorf("error = %q, want server_error", got)
	}
	if cause == "" {
		if len(events) != 0 || log != "" {
			t.Errorf("events = %+v, log = %q; want nothing for a caller that left", events, log)
		}
		return
	}
	if len(events) != 1 || events[0].Name != string(auditevent.AuditEndpointServerError) ||
		events[0].Extras["failure_stage"] != "subject_project" {
		t.Errorf("events = %+v, want one server error of the projection", events)
	}
	if strings.Count(log, "\n") != 1 || !strings.Contains(log, cause) {
		t.Errorf("log = %q, want one line naming %q", log, cause)
	}
}
