package registrationendpoint

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/op/store"
)

// unlistableSubjects is a grant store whose subject index does not answer.
type unlistableSubjects struct {
	store.GrantSubjectLister
	err error
}

func (s unlistableSubjects) ListSubjectsByClient(context.Context, string, string, int) (store.GrantSubjectPage, error) {
	return store.GrantSubjectPage{}, s.err
}

// TestDelete_ReportsSkippedNotifications deletes a client whose subjects
// cannot be listed: the deletion goes on, and the operator learns that nobody
// was told. A deletion that did not happen, or that had nobody to tell,
// reports no skipped notification.
func TestDelete_ReportsSkippedNotifications(t *testing.T) {
	t.Parallel()

	const event, cause = "dcr.cascade.subject_snapshot_failed", "subject index gone"
	for _, tc := range []struct {
		name               string
		streamErr          error
		hook, coordinator  bool
		logoutURI          string
		sessionRequired    bool
		wantStatus, events int
	}{
		{name: "hook skipped", hook: true, wantStatus: http.StatusNoContent, events: 1},
		{name: "logout skipped", coordinator: true, logoutURI: "https://rp.example.com/bcl", wantStatus: http.StatusNoContent, events: 1},
		{name: "client without a logout endpoint", coordinator: true, wantStatus: http.StatusNoContent},
		{name: "client that insists on a sid", coordinator: true, logoutURI: "https://rp.example.com/bcl", sessionRequired: true, wantStatus: http.StatusNoContent},
		{name: "no logout and no hook", logoutURI: "https://rp.example.com/bcl", wantStatus: http.StatusNoContent},
		{name: "not deleted", hook: true, streamErr: errors.New("stream store down"), wantStatus: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, st := newHangupStore(t)
			createStream(t, st, "stream-1")
			client, err := st.GetClient(t.Context(), hangupClientID)
			if err != nil {
				t.Fatal(err)
			}
			client.BackchannelLogoutURI, client.BackchannelLogoutSessionRequired = tc.logoutURI, tc.sessionRequired
			if err := st.UpdateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			rec, hook := &auditRecorder{}, 0
			deps := Deps{
				Audit: rec, GrantSubjects: unlistableSubjects{st.Grants().(store.GrantSubjectLister), errors.New(cause)},
				SSFStreams: &ssfProbe{SSFStreamStore: st.SSFStreams(), deleteErr: tc.streamErr},
			}
			if tc.hook {
				deps.OnClientDeletedSnapshot = func(context.Context, *store.Client, []string) error {
					hook++
					return nil
				}
			}
			if tc.coordinator {
				deps.Backchannel = &backchannel.Coordinator{} // never reached without a snapshot
			}
			w := s.serve(t, deps, http.MethodDelete, "")
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d %s, want %d", w.Code, w.Body, tc.wantStatus)
			}
			if hook != 0 {
				t.Errorf("snapshot hook ran %d times without a snapshot", hook)
			}
			if n := rec.named(event); n != tc.events {
				t.Errorf("%d %s events, want %d", n, event, tc.events)
			}
			for _, ev := range rec.events {
				if ev.Name == event && (ev.Level != audit.LevelError || ev.Cause == nil || ev.Extras["failure_stage"] != "grant_lookup" || ev.Extras["retryable"] != false || strings.Contains(ev.Message, cause)) {
					t.Errorf("event = %+v, want error level and the failed stage, with the cause for the operational log only", ev)
				}
			}
		})
	}
}
