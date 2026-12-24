package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/tokenendpoint"
	"github.com/libraz/go-oidc-provider/op/store"
)

// leavingPollStore loses the poll stamp, after ending the request when it can.
type leavingPollStore struct {
	store.CIBARequestStore
	leave context.CancelFunc
}

func (s leavingPollStore) RecordPoll(context.Context, string, time.Time, time.Duration) error {
	if s.leave != nil {
		s.leave()
	}
	return context.Canceled
}

// TestPollObservation_CallerLeftIsNoFailure polls and hangs up while the poll is
// stamped. The event that tells of a store outage must not count that.
func TestPollObservation_CallerLeftIsNoFailure(t *testing.T) {
	t.Parallel()

	for name, left := range map[string]bool{"caller left": true, "caller stays": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newCIBAFixture(t)
			f.seedCIBARequest(t, &store.CIBARequest{ID: "auth-req-left", Scope: []string{"openid"}, Status: store.CIBARequestStatusPending})
			emitter := &recordingEmitter{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			polls := leavingPollStore{CIBARequestStore: f.store.CIBARequests()}
			if left {
				polls.leave = cancel
			}
			f.deps.Audit, f.deps.CIBARequests = emitter, polls

			form := url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {"auth-req-left"}}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(f.client.ID, f.secret)
			tokenendpoint.Handler(f.deps).ServeHTTP(httptest.NewRecorder(), req)

			got := 0
			for _, ev := range emitter.events {
				if ev.Name == ciba.AuditPollObservationFailed {
					got++
				}
			}
			if (got == 0) != left {
				t.Errorf("%d events with the caller left %v: %v", got, left, eventNames(emitter.events))
			}
		})
	}
}
