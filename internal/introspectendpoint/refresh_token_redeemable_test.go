package introspectendpoint_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	httptestutil "github.com/libraz/go-oidc-provider/internal/testutil/httptest"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

var errStoreDown = errors.New("store unavailable")

// downStore is the reference store with one read that fails.
type downStore struct {
	*inmem.Store
	revocations bool
	grants      bool
}

func (s downStore) GrantRevocations() store.GrantRevocationStore {
	if s.revocations {
		return downRevocations{s.Store.GrantRevocations()}
	}
	return s.Store.GrantRevocations()
}

func (s downStore) Grants() store.GrantStore {
	if s.grants {
		lister, _ := s.Store.Grants().(store.GrantClientLister)
		return downGrants{lister}
	}
	return s.Store.Grants()
}

type downRevocations struct{ store.GrantRevocationStore }

func (downRevocations) IsIssuanceRevoked(context.Context, string, time.Time) (bool, error) {
	return false, errStoreDown
}

type downGrants struct{ store.GrantClientLister }

func (downGrants) Find(context.Context, string) (*store.Grant, error) { return nil, errStoreDown }

type downUsers struct{ store.UserStore }

func (downUsers) FindBySubject(context.Context, string) (*store.User, error) {
	return nil, errStoreDown
}

// TestHandler_RefreshTokenActiveMeansRedeemable introspects one refresh token
// and then redeems it: "active" and a 200 at the token endpoint always go
// together (RFC 7662 §2.2), for the scope the answer names.
func TestHandler_RefreshTokenActiveMeansRedeemable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	issued := now.Add(-time.Minute)
	const custom = store.RefreshOriginCustomGrant

	for _, tc := range []struct {
		name       string
		origin     store.RefreshTokenOrigin
		grantOf    string // subject of the stored grant, none when empty
		subject    string // subject on the refresh token
		tombstone  time.Time
		accessOnly bool
		down       downStore
		usersDown  bool
		strict     bool     // refresh tokens need offline_access
		scope      []string // scope of the chain, openid when nil
		left       string   // the part of scope a refresh may still ask for
		issuedSub  string   // the sub the chain was issued with
		noSub      bool     // the subject generator fails for the client
		status     int
		stage      string
	}{
		{name: "ordinary chain", grantOf: "alice", subject: "alice", status: http.StatusOK},
		{name: "grant closed after the issue", grantOf: "alice", subject: "alice", tombstone: now, status: http.StatusBadRequest},
		{name: "grant closed in the instant of the issue", grantOf: "alice", subject: "alice", tombstone: issued, status: http.StatusBadRequest},
		{name: "grant closed before the issue", grantOf: "alice", subject: "alice", tombstone: issued.Add(-time.Second), status: http.StatusOK},
		{name: "only access tokens revoked", grantOf: "alice", subject: "alice", tombstone: now, accessOnly: true, status: http.StatusOK},
		{name: "user gone", grantOf: "bob", subject: "bob", status: http.StatusBadRequest},
		{name: "custom grant without a grant record", origin: custom, subject: "svc-bob", status: http.StatusOK},
		{name: "token exchange of a user", origin: custom, grantOf: "alice", subject: "public-alice", status: http.StatusOK},
		{name: "token exchange of a user who is gone", origin: custom, grantOf: "bob", subject: "public-bob", status: http.StatusBadRequest},
		{name: "token exchange with the grant closed", origin: custom, grantOf: "alice", subject: "public-alice", tombstone: now, status: http.StatusBadRequest},

		{name: "code chain", origin: store.RefreshOriginAuthCode, grantOf: "alice", subject: "alice", status: http.StatusOK},
		{name: "code chain without its grant record", origin: store.RefreshOriginAuthCode, subject: "alice", status: http.StatusBadRequest},
		{name: "device_code chain without a grant record", origin: store.RefreshOriginDeviceCode, subject: "alice", status: http.StatusOK},
		{name: "CIBA chain without a grant record", origin: store.RefreshOriginCIBA, subject: "alice", status: http.StatusOK},
		{name: "chain without an origin or a grant record", subject: "alice", status: http.StatusOK},

		{name: "strict policy without offline_access", grantOf: "alice", subject: "alice", strict: true, status: http.StatusBadRequest},
		{name: "strict policy with offline_access", grantOf: "alice", subject: "alice", strict: true, scope: []string{"openid", "offline_access"}, status: http.StatusOK},
		{name: "strict policy on a custom grant", origin: custom, subject: "svc-bob", strict: true, status: http.StatusOK},

		{name: "scope no longer registered", grantOf: "alice", subject: "alice", scope: []string{"openid", "gone"}, left: "openid", status: http.StatusBadRequest},
		{name: "scope restricted to another client", grantOf: "alice", subject: "alice", scope: []string{"openid", "restricted"}, left: "openid", status: http.StatusBadRequest},
		{name: "no scope left", grantOf: "alice", subject: "alice", scope: []string{"gone", "restricted"}, status: http.StatusBadRequest},
		{name: "chain without a scope", origin: custom, subject: "svc-bob", scope: []string{}, status: http.StatusInternalServerError},

		{name: "sub as issued", grantOf: "alice", subject: "alice", issuedSub: "alice", status: http.StatusOK},
		{name: "client yields another sub", grantOf: "alice", subject: "alice", issuedSub: "pairwise-alice", status: http.StatusBadRequest},

		{name: "sub cannot be derived", grantOf: "alice", subject: "alice", issuedSub: "sub-alice", noSub: true, status: http.StatusInternalServerError},

		{name: "revocation store down", grantOf: "alice", subject: "alice", down: downStore{revocations: true}, status: http.StatusInternalServerError, stage: "grant_closure_check"},
		{name: "user store down", grantOf: "alice", subject: "alice", usersDown: true, status: http.StatusInternalServerError, stage: "user_lookup"},
		{name: "grant store down for a code chain", origin: store.RefreshOriginAuthCode, grantOf: "alice", subject: "alice", down: downStore{grants: true}, status: http.StatusInternalServerError, stage: "grant_lookup"},
		{name: "grant store down for a token exchange", origin: custom, grantOf: "alice", subject: "public-alice", down: downStore{grants: true}, status: http.StatusInternalServerError, stage: "grant_lookup"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			clock := fixedClock{now: now}
			base := inmem.New(inmem.WithClock(clock))
			base.PutUser(ctx, &store.User{Subject: "alice"})
			tc.down.Store = base
			users := base.Users()
			if tc.usersDown {
				users = downUsers{users}
			}
			capture := newAuditCapture()
			opts := []op.Option{
				op.WithScope(op.Scope{Name: "restricted", AllowedClients: []string{"client-other"}}),
				op.WithFeature(feature.Introspect), op.WithStore(tc.down), op.WithUserStore(users),
				op.WithAuditLogger(capture.logger()),
			}
			if tc.strict {
				opts = append(opts, op.WithStrictOfflineAccess())
			}
			if tc.noSub {
				opts = append(opts, op.WithSubjectGenerator(failingFor{clientID: "client-redeemable"}))
			}
			scope := tc.scope
			if scope == nil {
				scope = []string{"openid"}
			}
			prov := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(opts...))
			prov.Store = base
			f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/introspect", clock: clock}
			client, secret := f.confidentialClient(t, "client-redeemable")
			client.Scopes = []string{"openid", "offline_access", "restricted"}
			if err := base.UpdateClient(ctx, client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}
			other, otherSecret := f.confidentialClient(t, "client-other")

			if tc.grantOf != "" {
				if err := base.Grants().Save(ctx, &store.Grant{
					ID: "grant-1", Subject: tc.grantOf, ClientID: client.ID, Scope: []string{"openid"},
					CreatedAt: issued, UpdatedAt: issued,
				}); err != nil {
					t.Fatalf("Grants.Save: %v", err)
				}
			}
			if !tc.tombstone.IsZero() {
				if err := base.GrantRevocations().RevokeGrant(ctx, store.GrantTombstone{
					GrantID: "grant-1", RevokedAt: tc.tombstone, ExpiresAt: now.Add(time.Hour), AccessTokensOnly: tc.accessOnly,
				}); err != nil {
					t.Fatalf("RevokeGrant: %v", err)
				}
			}
			if err := base.RefreshTokens().Save(ctx, &store.RefreshToken{
				ID: "rt-1", ClientID: client.ID, Subject: tc.subject, SubjectPublic: tc.origin == custom,
				GrantID: "grant-1", Origin: tc.origin, Scope: scope, IssuedSubject: tc.issuedSub,
				CreatedAt: issued, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("RefreshTokens.Save: %v", err)
			}

			introspect := func(id, secret string) map[string]any {
				resp := f.post(t, url.Values{"token": {"rt-1"}}, id, secret)
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("introspection status=%d", resp.StatusCode)
				}
				return decodeJSON(t, resp)
			}
			// Another client's question reads nothing further.
			if body := introspect(other.ID, otherSecret); body["active"] != false {
				t.Errorf("another client's token: %v", body)
			}
			if events := capture.findEvents(t, string(audit.IntrospectionError)); len(events) != 0 {
				t.Errorf("another client's question raised %v", events)
			}

			body := introspect(client.ID, secret)
			if active := tc.status == http.StatusOK || tc.left != ""; body["active"] != active || (!active && len(body) != 1) {
				t.Errorf("introspection = %v, want active=%t", body, active)
			}
			if scope, _ := body["scope"].(string); tc.left != "" && scope != tc.left {
				t.Errorf("introspection scope = %q, want %q", scope, tc.left)
			}
			events := capture.findEvents(t, string(audit.IntrospectionError))
			switch {
			case tc.stage == "" && len(events) != 0:
				t.Errorf("introspection.error raised without a fault: %v", events)
			case tc.stage != "" && len(events) != 1:
				t.Errorf("introspection.error raised %d times, want 1", len(events))
			case tc.stage != "":
				if extras, _ := events[0]["extras"].(map[string]any); extras["failure_stage"] != tc.stage {
					t.Errorf("failure_stage = %v, want %s", extras["failure_stage"], tc.stage)
				}
			}

			if faults := capture.findEvents(t, string(audit.EndpointServerError)); (len(faults) != 0) != (tc.noSub || tc.stage != "") {
				t.Errorf("endpoint.server_error = %v", faults)
			}

			redeem := func(want int, form url.Values) {
				form.Set("grant_type", "refresh_token")
				form.Set("refresh_token", "rt-1")
				resp := httptestutil.PostForm(t, prov.HTTPClient(nil), prov.Server.URL+"/oidc/token", form, client.ID, secret)
				defer resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("/token status=%d body=%v, want %d", resp.StatusCode, decodeJSON(t, resp), want)
				}
			}
			redeem(tc.status, url.Values{})
			if tc.left != "" {
				redeem(http.StatusOK, url.Values{"scope": {tc.left}})
			}
		})
	}
}
