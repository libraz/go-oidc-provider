package authorizeendpoint

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// completionTestClock is a fixed [Clock].
type completionTestClock struct{ now time.Time }

func (c completionTestClock) Now() time.Time { return c.now }

// TestRefreshCompletionSession_RequiresTheServingSession pins that a resumed
// completion served by an existing session is refused once that session ended
// or the browser moved to another account.
func TestRefreshCompletionSession_RequiresTheServingSession(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	clock := completionTestClock{now: now}
	cookieCodec, err := cookie.NewCodec(bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatalf("cookie.NewCodec: %v", err)
	}
	codec, err := sessions.NewCodec(cookieCodec)
	if err != nil {
		t.Fatalf("sessions.NewCodec: %v", err)
	}
	manager, err := sessions.NewManager(sessions.Config{
		Codec: codec,
		Store: inmem.New(inmem.WithClock(clock)).Sessions(),
		Clock: clock.Now,
	})
	if err != nil {
		t.Fatalf("sessions.NewManager: %v", err)
	}
	records := map[string]store.Session{}
	establish := func(id string) string {
		plan, err := manager.PlanEstablishment(context.Background(), sessions.EstablishPlan{
			Login:                sessions.Login{Subject: "subject-" + id, AuthTime: now},
			StableSessionID:      id,
			StableChooserGroupID: "group-" + id,
			Now:                  now,
		})
		if err != nil {
			t.Fatalf("PlanEstablishment: %v", err)
		}
		out, err := manager.Establish(context.Background(), plan)
		if err != nil {
			t.Fatalf("Establish: %v", err)
		}
		records[id] = plan.Record
		return out.Cookie
	}
	serving, other, ended := establish("serving"), establish("other"), establish("ended")
	if err := manager.Logout(context.Background(), "ended"); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	// The plan of a session whose sign-in has been written anew since.
	rewritten := records["serving"]
	rewritten.AuthTime = now.Add(-time.Hour)
	records["rewritten"] = rewritten
	deps := resolved{Deps: Deps{Sessions: manager, Clock: clock}}

	for _, tc := range []struct {
		name, cookie, sessionID string
		mode                    sessions.EstablishMode
		want                    error
	}{
		{"reuse, same session", serving, "serving", sessions.EstablishReuse, nil},
		{"reuse, switched account", other, "serving", sessions.EstablishReuse, errSessionAuthnUnavailable},
		{"reuse, no cookie", "", "serving", sessions.EstablishReuse, errSessionAuthnUnavailable},
		{"reuse, ended session", ended, "ended", sessions.EstablishReuse, errSessionAuthnUnavailable},
		{"reuse, rewritten session", serving, "rewritten", sessions.EstablishReuse, errSessionAuthnUnavailable},
		{"switch, same session", other, "serving", sessions.EstablishSwitch, nil},
		{"switch, rewritten session", other, "rewritten", sessions.EstablishSwitch, errSessionAuthnUnavailable},
		{"switch, ended session", serving, "ended", sessions.EstablishSwitch, errSessionAuthnUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://op.example/", http.NoBody)
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: cookie.SessionProfile.Name, Value: tc.cookie})
			}
			intent := &authorize.CompletionIntent{Session: encodeCompletionSession(sessions.Establishment{
				Mode: tc.mode, Record: records[tc.sessionID],
			})}
			if err := refreshCompletionSession(httptest.NewRecorder(), r, deps, intent); !errors.Is(err, tc.want) {
				t.Errorf("err=%v want %v", err, tc.want)
			}
		})
	}
}
