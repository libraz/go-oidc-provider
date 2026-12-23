package registrationendpoint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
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
// was told. A deletion that did not happen reports no skipped notification.
func TestDelete_ReportsSkippedNotifications(t *testing.T) {
	t.Parallel()

	const event, cause = "dcr.cascade.subject_snapshot_failed", "subject index gone"
	for _, tc := range []struct {
		name               string
		streamErr          error
		wantStatus, events int
	}{
		{"deleted", nil, http.StatusNoContent, 1},
		{"not deleted", errors.New("stream store down"), http.StatusInternalServerError, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, st := newHangupStore(t)
			createStream(t, st, "stream-1")
			rec, hook := &auditRecorder{}, 0
			w := s.serve(t, Deps{
				Audit: rec, GrantSubjects: unlistableSubjects{st.Grants().(store.GrantSubjectLister), errors.New(cause)},
				SSFStreams: &ssfProbe{SSFStreamStore: st.SSFStreams(), deleteErr: tc.streamErr},
				OnClientDeletedSnapshot: func(context.Context, *store.Client, []string) error {
					hook++
					return nil
				},
			}, http.MethodDelete, "")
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
				if ev.Name == event && (ev.Level != audit.LevelError || strings.Contains(fmt.Sprintf("%v", ev), cause)) {
					t.Errorf("event = %+v, want error level and no cause", ev)
				}
			}
		})
	}
}
