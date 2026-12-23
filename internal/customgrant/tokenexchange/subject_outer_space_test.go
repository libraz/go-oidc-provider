//nolint:testpackage // reuses the unexported store fixtures of this package
package tokenexchange

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/customgrant"
	"github.com/libraz/go-oidc-provider/op/store"
)

// A token issued for a subject the OP does not accept is refused as a bad
// token, not as a fault of the server, whether its own subject or only the
// one of the grant behind it is unusable.
func TestHandle_StoredUnusableSubject(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	client := &store.Client{ID: "subject-client", Scopes: []string{"read"}, GrantTypes: []string{GrantType}}
	cases := map[string]struct {
		subject   string
		projected bool
		wantCode  string
	}{
		"clean subject":                {subject: "user-1"},
		"clean subject, projected":     {subject: "user-1", projected: true},
		"leading space":                {subject: " user-1", wantCode: "invalid_grant"},
		"trailing space":               {subject: "user-1 ", wantCode: "invalid_grant"},
		"no-break space":               {subject: "user-1\u00A0", wantCode: "invalid_grant"},
		"longest":                      {subject: strings.Repeat("s", 255)},
		"too long":                     {subject: strings.Repeat("s", 256), wantCode: "invalid_grant"},
		"NUL":                          {subject: "user\x00-1", wantCode: "invalid_grant"},
		"invalid UTF-8":                {subject: "user\xff-1", projected: true, wantCode: "invalid_grant"},
		"only the grant has the space": {subject: "user-1 ", projected: true, wantCode: "invalid_grant"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			st := seedOpaqueSubjectToken(t, &store.OpaqueAccessToken{
				ID: "opaque-1", GrantID: "grant-1", Subject: tc.subject, ClientID: client.ID,
				Scope: []string{"read"}, ExpiresAt: now.Add(time.Hour),
			})
			if err := st.Grants().Save(t.Context(), &store.Grant{
				ID: "grant-1", Subject: tc.subject, ClientID: client.ID, Scope: []string{"read"},
			}); err != nil {
				t.Fatalf("Grants.Save: %v", err)
			}
			h := &Handler{
				policy: func(context.Context, RequestView) (*Decision, error) {
					return &Decision{GrantedScope: []string{"read"}}, nil
				},
				clock:              fixedClock{now: now},
				opaqueAccessTokens: st.OpaqueAccessTokens(),
				clients:            st.Clients(),
				grants:             st.Grants(),
				maxAccessTTL:       time.Hour,
			}
			if tc.projected {
				h.subjectProjector = func(context.Context, string, *store.Client) (string, error) {
					return "projected-sub", nil
				}
			}
			_, err := h.Handle(t.Context(), customgrant.Request{
				Client: client,
				Form: map[string][]string{
					"subject_token":      {"opaque-1"},
					"subject_token_type": {TokenTypeAccessToken},
				},
			})
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("Handle: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("the exchange accepted the token")
			}
			if got := wireCode(t, err); got != tc.wantCode {
				t.Fatalf("error = %s, want %s", got, tc.wantCode)
			}
		})
	}
}
