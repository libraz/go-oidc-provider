package tokenexchange

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/customgrant"
	"github.com/libraz/go-oidc-provider/op/store"
)

// faultyGrants fails every lookup.
type faultyGrants struct{ store.GrantStore }

func (faultyGrants) Find(context.Context, string) (*store.Grant, error) {
	return nil, errors.New("grant store is down")
}

// TestFailureEvents_LogTheirCauseOnce drives each failure event of an exchange
// and then the endpoint's own server_error event for the same error. The
// operational log names the cause under the event that knows the token, and
// not a second time; the audit record holds none of it.
func TestFailureEvents_LogTheirCauseOnce(t *testing.T) {
	t.Parallel()

	client := &store.Client{ID: "exchanger"}
	for name, tc := range map[string]struct {
		fail  func(ctx context.Context, h *Handler) error
		event string
		cause string
	}{
		"token could not be judged": {
			func(ctx context.Context, h *Handler) error {
				err := fmt.Errorf("%w: registry is down", errTokenNotJudged)
				return h.translateLookupErr(ctx, client, err, lookupResult{reason: reasonRegistryError}, true)
			},
			auditSubjectTokenRegistryError, "registry is down",
		},
		"grant of the token could not be read": {
			func(ctx context.Context, h *Handler) error {
				h.grants = faultyGrants{}
				_, err := h.grantLineage(ctx, client, TokenView{GrantID: "g"})
				return err
			},
			auditSubjectTokenRegistryError, "grant store is down",
		},
		"claims of the policy cannot be encoded": {
			func(ctx context.Context, h *Handler) error {
				view := TokenView{Scope: []string{"api"}, ClientID: "origin"}
				_, err := h.buildResponse(ctx, customgrant.Request{Client: client}, view, nil, nil, []string{"api"}, nil,
					&Decision{ExtraClaims: map[string]any{"x": make(chan int)}})
				return err
			},
			auditPolicyError, "extra_claims_unusable",
		},
		"ID-JAG decision names no client": {
			func(ctx context.Context, h *Handler) error {
				return h.checkIDJAGDecision(ctx, client, "user", idjagInput{}, &IDJAGDecision{}, nil)
			},
			auditPolicyError, "empty_client_id",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var log strings.Builder
			trail := &recordingEmitter{}
			emitter := audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), trail)
			err := tc.fail(t.Context(), &Handler{audit: emitter})
			if err == nil {
				t.Fatal("no error")
			}
			emitter.Emit(t.Context(), audit.Event{Name: "endpoint.server_error", Level: audit.LevelError, Cause: err})

			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if len(lines) != 1 {
				t.Fatalf("log = %q, want one line", lines)
			}
			for _, want := range []string{tc.event, "level=ERROR", tc.cause} {
				if !strings.Contains(lines[0], want) {
					t.Errorf("line = %s, want %q in it", lines[0], want)
				}
			}
			if len(trail.events) != 2 || trail.events[0].Name != tc.event || trail.events[0].Cause != nil {
				t.Errorf("audit trail = %+v, want %s first and no cause", trail.events, tc.event)
			}
		})
	}
}

// TestFailureEvents_StaySilentForACallerThatLeft: the store stopped because the
// request ended, which is no fault.
func TestFailureEvents_StaySilentForACallerThatLeft(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	trail := &recordingEmitter{}
	h := &Handler{audit: trail, grants: canceledGrants{}}
	if _, err := h.grantLineage(ctx, &store.Client{ID: "exchanger"}, TokenView{GrantID: "g"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
	if len(trail.events) != 0 {
		t.Errorf("events = %+v, want none", trail.events)
	}
}

// canceledGrants answers as a store whose query ended with the request.
type canceledGrants struct{ store.GrantStore }

func (canceledGrants) Find(ctx context.Context, _ string) (*store.Grant, error) {
	return nil, ctx.Err()
}
