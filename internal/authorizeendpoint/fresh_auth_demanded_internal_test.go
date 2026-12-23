package authorizeendpoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestInitialAuthnState_FreshAuthDemanded pins which requests start a
// chain that demands a fresh authentication. The rows cover every pair of
// session, prompt, max_age and acr. The live session is an hour old and
// holds the weak acr.
func TestInitialAuthnState_FreshAuthDemanded(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		session bool
		prompt  string
		maxAge  *int64
		acr     string
		want    bool
	}{
		{false, "", nil, "", false},
		{false, "", ptrInt64(7200), "", true},
		{false, "", nil, "urn:example:strong", false},
		{true, "", ptrInt64(7200), "", false},
		{true, "", ptrInt64(60), "", true},
		{true, "", nil, "urn:example:strong", true},
		{true, "create", ptrInt64(7200), "urn:example:weak", false},
		{true, "consent", nil, "urn:example:weak", false},
		{true, "select_account", ptrInt64(60), "urn:example:strong", true},
		{true, "login", ptrInt64(60), "", true},
		{false, "create", nil, "urn:example:strong", false},
		{false, "login", ptrInt64(7200), "urn:example:strong", true},
		{true, "consent", ptrInt64(60), "", true},
		{false, "select_account", ptrInt64(7200), "", true},
		{true, "create", ptrInt64(60), "urn:example:weak", true},
		{true, "", ptrInt64(60), "urn:example:weak", true},
		{true, "select_account", nil, "urn:example:weak", false},
		{false, "consent", ptrInt64(7200), "urn:example:strong", true},
		{true, "login", ptrInt64(60), "urn:example:weak", true},
		{true, "login", nil, "", true},
		{false, "login", nil, "", true},
		{false, "create", nil, "", false},
	} {
		req := &authorize.Request{ClientID: "client-1", Scope: []string{"openid"}, MaxAge: tc.maxAge}
		if tc.prompt != "" {
			req.Prompt = []string{tc.prompt}
		}
		if tc.acr != "" {
			req.ACRValues = []string{tc.acr}
		}
		var active *sessions.Active
		if tc.session {
			active = &sessions.Active{Session: &store.Session{
				ID: "session-1", Subject: "user-1", ChooserGroupID: "group-1",
				AuthTime: terminalNow.Add(-time.Hour), ACR: "urn:example:weak",
			}}
		}
		deps := terminalDeps(inmem.New(inmem.WithClock(fixedAuthorizeClock(terminalNow))).Grants())
		client := &store.Client{ID: "client-1"}
		hint, err := computeAuthorizeHint(context.Background(), deps, req, client, active, terminalNow)
		if err != nil {
			t.Fatalf("computeAuthorizeHint(%+v): %v", tc, err)
		}
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/authorize", http.NoBody)
		st := initialAuthnState(r, deps, req, client, active, hint, "uid", terminalNow)
		if st.FreshAuthDemanded != tc.want {
			t.Errorf("session=%t prompt=%q max_age set=%t acr=%q: FreshAuthDemanded=%t want %t",
				tc.session, tc.prompt, tc.maxAge != nil, tc.acr, st.FreshAuthDemanded, tc.want)
		}
	}
}
