package authorizeendpoint

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestSilentCommit_RefusesAGrantNarrowedSinceTheDecision serves a request that
// was approved against a grant another request has narrowed since. The code
// would carry a scope the user no longer grants, so none is stored and the
// request is left to be decided again.
func TestSilentCommit_RefusesAGrantNarrowedSinceTheDecision(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		stored []string
		served bool
	}{
		"unchanged": {[]string{"openid", "email"}, true},
		"narrowed":  {[]string{"openid"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
			clock := fixedAuthorizeClock(now)
			backing := inmem.New(inmem.WithClock(clock))
			decided := &store.Grant{ID: "grant-1", Subject: "user-1", ClientID: "client-1", Scope: []string{"openid", "email"}, CreatedAt: now, UpdatedAt: now}
			current := *decided
			current.Scope = tc.stored
			if err := backing.Grants().Save(t.Context(), &current); err != nil {
				t.Fatalf("Save grant: %v", err)
			}
			deps := resolved{Deps: Deps{
				Codes:        backing.AuthorizationCodes(),
				Grants:       backing.Grants(),
				PARs:         backing.PushedAuthRequests(),
				Transactions: backing,
				Clock:        clock,
				AuthCodeTTL:  time.Minute,
				Issuer:       "https://op.example.com",
			}}
			req := &authorize.Request{
				ClientID: "client-1", ResponseType: "code", RedirectURI: "https://rp.example.com/cb", State: "state-1",
				Scope: []string{"openid", "email"}, CodeChallenge: "challenge", CodeChallengeMethod: "S256",
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://op.example.com/authorize", http.NoBody)
			answered := mintAndRedirect(w, r, deps, req, &store.Client{ID: "client-1"},
				&sessions.Active{Session: &store.Session{ID: "session-1", Subject: "user-1", ChooserGroupID: "group-1"}},
				authorizeHint{decision: decisionMint, grant: decided})

			location := w.Header().Get("Location")
			if got := strings.Contains(location, "code="); got != tc.served {
				t.Errorf("a code was sent = %v, want %v: %d %q", got, tc.served, w.Code, location)
			}
			if answered != tc.served || (!answered && location != "") {
				t.Errorf("answered = %v with Location %q, want %v", answered, location, tc.served)
			}
		})
	}
}
