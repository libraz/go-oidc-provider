package introspectendpoint_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/subject"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// failingFor is a subject generator that fails for one client, with the error
// of a store of its own.
type failingFor struct{ clientID string }

func (g failingFor) Generate(_ context.Context, in subject.GeneratorInput) (subject.Subject, error) {
	if in.Client.ID == g.clientID {
		return "", fmt.Errorf("read the sector registry: %w", store.ErrNotFound)
	}
	return subject.Subject("sub-" + in.InternalUserID), nil
}

// TestOpaqueTokenWithoutARecordedSubject presents a live opaque token whose
// record holds no issued sub, as one stored before the field existed. The
// readers derive it from the client. A derivation that fails is a fault of the
// OP and never the token's: /userinfo says so, and introspection, whose answer
// may not show it, reports it on the audit stream.
func TestOpaqueTokenWithoutARecordedSubject(t *testing.T) {
	t.Parallel()

	clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
	for name, tc := range map[string]struct {
		clientID string
		status   int // of /userinfo
		active   bool
	}{
		"derivation works": {clientID: "client-derived", status: http.StatusOK, active: true},
		"derivation fails": {clientID: "client-broken", status: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			capture := newAuditCapture()
			prov := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(
				op.WithFeature(feature.Introspect),
				op.WithAuditLogger(capture.logger()),
				op.WithSubjectGenerator(failingFor{clientID: "client-broken"}),
			))
			f := &fixture{
				prov:     prov,
				endpoint: prov.Server.URL + "/oidc/introspect",
				signer:   tokens.SigningKey{KeyID: prov.SigningKey.KeyID, Signer: prov.SigningKey.Signer},
				clock:    clock,
			}
			client, secret := f.confidentialClient(t, tc.clientID)
			prov.Store.PutUser(t.Context(), &store.User{Subject: "user-1"})
			if err := prov.Store.Grants().Save(t.Context(), &store.Grant{
				ID: "grant-1", Subject: "user-1", ClientID: client.ID, Scope: []string{"openid"},
				CreatedAt: clock.now, UpdatedAt: clock.now,
			}); err != nil {
				t.Fatalf("Save grant: %v", err)
			}
			f.saveOpaqueAccessToken(t, &store.OpaqueAccessToken{
				ID: "opaque-old", GrantID: "grant-1", Subject: "user-1", ClientID: client.ID,
				Scope: []string{"openid"}, Audience: prov.Issuer,
				IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Hour),
			})

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, prov.Server.URL+"/oidc/userinfo", http.NoBody)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer opaque-old")
			info, err := prov.Server.Client().Do(req)
			if err != nil {
				t.Fatalf("GET /userinfo: %v", err)
			}
			defer info.Body.Close()
			if info.StatusCode != tc.status {
				t.Errorf("/userinfo status = %d, want %d", info.StatusCode, tc.status)
			}
			if tc.active {
				if body := decodeJSON(t, info); body["sub"] != "sub-user-1" {
					t.Errorf("/userinfo sub = %v, want sub-user-1", body["sub"])
				}
			} else if got := info.Header.Get("WWW-Authenticate"); got != "" {
				t.Errorf("/userinfo challenges with %q for a fault inside the OP", got)
			}

			intro := f.post(t, url.Values{"token": {"opaque-old"}}, client.ID, secret)
			defer intro.Body.Close()
			body := decodeJSON(t, intro)
			if intro.StatusCode != http.StatusOK || body["active"] != tc.active {
				t.Fatalf("introspection = %d %v, want 200 with active %v", intro.StatusCode, body, tc.active)
			}
			if tc.active && body["sub"] != "sub-user-1" {
				t.Errorf("introspection sub = %v, want sub-user-1", body["sub"])
			}

			got := map[any]any{}
			for _, ev := range capture.findEvents(t, string(audit.EndpointServerError)) {
				extras, _ := ev["extras"].(map[string]any)
				got[extras["endpoint"]] = extras["failure_stage"]
			}
			if tc.active {
				if len(got) != 0 {
					t.Errorf("server errors %v for a token that works", got)
				}
				return
			}
			if len(got) != 2 || got["introspection"] != "subject_project" || got["userinfo"] == nil {
				t.Errorf("server errors = %v, want one of each reader", got)
			}
		})
	}
}
