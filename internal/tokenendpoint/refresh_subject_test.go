package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

func perClientSubject(_ context.Context, raw string, client *store.Client) (string, error) {
	return raw + "@" + client.ID, nil
}

func storedRefresh(t *testing.T, s *inmem.Store, token string) *store.RefreshToken {
	t.Helper()
	rec, err := s.RefreshTokens().Find(context.Background(), token)
	if err != nil {
		t.Fatalf("Find refresh token %q: %v", token, err)
	}
	return rec
}

// TestRefreshSubject_EveryGrantRecordsIt covers the grants that root a
// refresh chain beside the authorization code: each stores the sub of the
// tokens it issued.
func TestRefreshSubject_EveryGrantRecordsIt(t *testing.T) {
	t.Parallel()

	t.Run("device code", func(t *testing.T) {
		t.Parallel()
		f := newDeviceCodeFixture(t)
		f.deps.SubjectProjector = perClientSubject
		seedSubject(t, f.store, "user-1")
		f.seedDeviceCode(t, &store.DeviceCode{
			ID: "dc-sub", UserCode: "BCDF-GHJK", Subject: "user-1", Scope: []string{"openid"},
			Status: store.DeviceCodeStatusApproved, AuthTime: f.clock.now,
		})
		body := decodeRecorderJSON(t, f.post(t, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {"dc-sub"}}))
		requireRecordedSubject(t, f.store, body)
	})
	t.Run("CIBA", func(t *testing.T) {
		t.Parallel()
		f := newCIBAFixture(t)
		f.deps.SubjectProjector = perClientSubject
		seedSubject(t, f.store, "user-1")
		f.seedCIBARequest(t, &store.CIBARequest{
			ID: "ciba-sub", Subject: "user-1", Scope: []string{"openid"},
			Status: store.CIBARequestStatusApproved, AuthTime: f.clock.now,
		})
		body := decodeRecorderJSON(t, f.post(t, url.Values{
			"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {"ciba-sub"},
		}))
		requireRecordedSubject(t, f.store, body)
	})
	t.Run("custom grant", func(t *testing.T) {
		t.Parallel()
		const grantURN = "urn:example:grant-type:issued-subject"
		f, _ := customGrantAuditFixture(t, &recordingGrant{name: grantURN, response: op.CustomGrantResponse{
			BoundAccessToken: &op.BoundAccessToken{Subject: "user-public"}, IssueRefreshToken: true,
			Subject: "user-public", Scope: []string{"read"},
		}})
		client, secret := customGrantRefreshClient(t, f.prov, "client-cg-sub", grantURN, []string{"read"}, nil)
		resp := f.post(t, url.Values{"grant_type": {grantURN}}, client.ID, secret)
		defer func() { _ = resp.Body.Close() }()
		requireRecordedSubject(t, f.prov.Store, decodeJSON(t, resp))
	})
}

func requireRecordedSubject(t *testing.T, s *inmem.Store, body map[string]any) {
	t.Helper()
	token, _ := body["refresh_token"].(string)
	access, _ := body["access_token"].(string)
	if token == "" || access == "" {
		t.Fatalf("no refresh token issued: %v", body)
	}
	if got, want := storedRefresh(t, s, token).IssuedSubject, decodeJWTPayload(t, access)["sub"]; got == "" || got != want {
		t.Errorf("IssuedSubject = %q, access token sub = %v", got, want)
	}
}

// subjectChain is one refresh chain of a pairwise client whose redirect
// host, and with it its users' sub, the test can move.
type subjectChain struct {
	*fixture
	now     *time.Time
	audit   *auditCapture
	client  *store.Client
	secret  string
	initial string
}

func newSubjectChain(t *testing.T, issued string) *subjectChain {
	t.Helper()
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	c := &subjectChain{now: &now, audit: newAuditCapture(), initial: "rt-subject"}
	prov := testkit.NewProvider(t, testkit.WithClock(movableClock{cur: &now}), testkit.WithOptions(
		op.WithPairwiseSubject([]byte("0123456789abcdef0123456789abcdef")), op.WithAuditLogger(c.audit.logger()),
	))
	c.fixture = &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token", clock: fixedClock{now: now}}
	c.client, c.secret = c.confidentialClientFixture(t)
	c.client.SubjectType = store.SubjectModePairwise
	c.moveTo(t, "https://rp.example.com/cb")
	c.seedRefreshToken(t, &store.RefreshToken{
		ID: c.initial, ClientID: c.client.ID, Subject: "user-1", GrantID: "grant-subject",
		Scope: []string{"openid"}, IssuedSubject: issued,
	})
	return c
}

func (c *subjectChain) moveTo(t *testing.T, redirectURI string) {
	t.Helper()
	c.client.RedirectURIs = []string{redirectURI}
	if err := c.prov.Store.UpdateClient(context.Background(), c.client); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
}

// refresh presents token and returns the ID Token's sub and the successor.
func (c *subjectChain) refresh(t *testing.T, token string) (sub, next string) {
	t.Helper()
	resp := c.post(t, refreshForm(token, ""), c.client.ID, c.secret)
	defer func() { _ = resp.Body.Close() }()
	body := decodeJSON(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh: %d %v", resp.StatusCode, body)
	}
	idToken, _ := body["id_token"].(string)
	sub, _ = decodeJWTPayload(t, idToken)["sub"].(string)
	next, _ = body["refresh_token"].(string)
	return sub, next
}

func (c *subjectChain) requireRefused(t *testing.T, token string) {
	t.Helper()
	resp := c.post(t, refreshForm(token, ""), c.client.ID, c.secret)
	defer func() { _ = resp.Body.Close() }()
	if body := decodeJSON(t, resp); resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the sub changed: %d %v, want 400 invalid_grant", resp.StatusCode, body)
	}
	if extras := auditExtras(t, c.audit, "refresh.subject_changed"); len(extras) != 1 || extras["grant_id"] != "grant-subject" {
		t.Errorf("refresh.subject_changed extras = %v, want grant_id alone", extras)
	}
}

// TestRefreshSubject_EmptyRecordHeals starts from a chain that recorded no
// sub: it refreshes, its successor records the sub it got, and from then on
// the chain is held to it, however often it rotates.
func TestRefreshSubject_EmptyRecordHeals(t *testing.T) {
	t.Parallel()

	c := newSubjectChain(t, "")
	first, token := c.refresh(t, c.initial)
	for range 2 {
		if got := storedRefresh(t, c.prov.Store, token).IssuedSubject; got == "" || got != first {
			t.Fatalf("successor records %q, want %q", got, first)
		}
		var sub string
		if sub, token = c.refresh(t, token); sub != first {
			t.Fatalf("sub = %q, want %q", sub, first)
		}
	}
	c.moveTo(t, "https://other.example.com/cb")
	c.requireRefused(t, token)
}

// TestRefreshSubject_EmptyRecordTakesTheMovedSub moves the client before the
// first refresh of a chain that recorded no sub.
func TestRefreshSubject_EmptyRecordTakesTheMovedSub(t *testing.T) {
	t.Parallel()

	stayed := newSubjectChain(t, "")
	before, _ := stayed.refresh(t, stayed.initial)
	moved := newSubjectChain(t, "")
	moved.moveTo(t, "https://other.example.com/cb")
	after, token := moved.refresh(t, moved.initial)
	if after == "" || after == before {
		t.Fatalf("sub = %q, want another one than %q", after, before)
	}
	if again, _ := moved.refresh(t, token); again != after {
		t.Errorf("second refresh: sub = %q, want %q", again, after)
	}
}

// TestRefreshSubject_RefusalSpendsNothing refuses while the client's sub
// differs and redeems the same token once the client is back.
func TestRefreshSubject_RefusalSpendsNothing(t *testing.T) {
	t.Parallel()

	c := newSubjectChain(t, "")
	first, token := c.refresh(t, c.initial)
	c.moveTo(t, "https://other.example.com/cb")
	c.requireRefused(t, token)
	if rec := storedRefresh(t, c.prov.Store, token); rec.ConsumedAt != nil || rec.Revoked {
		t.Fatalf("the refused token was spent: %+v", rec)
	}
	c.moveTo(t, "https://rp.example.com/cb")
	if sub, _ := c.refresh(t, token); sub != first {
		t.Errorf("sub = %q, want %q", sub, first)
	}
}

// TestRefreshSubject_GraceRetryIsHeldToIt presents a consumed token again
// inside the grace window, where no pre-consume check runs.
func TestRefreshSubject_GraceRetryIsHeldToIt(t *testing.T) {
	t.Parallel()

	c := newSubjectChain(t, "")
	_, token := c.refresh(t, c.initial)
	_, next := c.refresh(t, token)
	*c.now = c.now.Add(5 * time.Second)
	if _, again := c.refresh(t, token); again != next {
		t.Fatalf("grace retry returned another successor")
	}
	c.moveTo(t, "https://other.example.com/cb")
	c.requireRefused(t, token)
	c.moveTo(t, "https://rp.example.com/cb")
	if _, again := c.refresh(t, next); again == "" {
		t.Error("the successor no longer refreshes: the refusal retired the chain")
	}
}

// laggingRefreshStore answers its first Find with a miss, as a read replica
// that has not received the record yet does.
type laggingRefreshStore struct {
	store.RefreshTokenStore
	caughtUp *atomic.Bool
}

func (s laggingRefreshStore) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	if !s.caughtUp.Swap(true) {
		return nil, store.ErrNotFound
	}
	return s.RefreshTokenStore.Find(ctx, id)
}

// TestRefreshSubject_HoldsWhenThePreflightMissesTheRecord refuses a first use
// that only Consume finds. With transactions the refusal rolls the Consume
// back; without them the token is spent, as for every check made after it.
func TestRefreshSubject_HoldsWhenThePreflightMissesTheRecord(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		transactional bool
	}{
		{name: "with transactions", transactional: true},
		{name: "without transactions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newScopeClaimsHarness(t, nil, true)
			saveScopeClaimsGrant(t, h, []string{"openid"})
			if err := h.store.RefreshTokens().Save(context.Background(), &store.RefreshToken{
				ID: "rt-lag", ClientID: scopeClaimsClientID, Subject: scopeClaimsSubject, GrantID: "grant-sc",
				Scope: []string{"openid"}, ExpiresAt: h.clock.now.Add(time.Hour), CreatedAt: h.clock.now,
				IssuedSubject: "sub-before-the-change", AuthorizationRecorded: true,
			}); err != nil {
				t.Fatalf("RefreshTokens.Save: %v", err)
			}
			h.deps.SubjectProjector = perClientSubject
			h.deps.RefreshTokens = laggingRefreshStore{RefreshTokenStore: h.store.RefreshTokens(), caughtUp: &atomic.Bool{}}
			if tc.transactional {
				h.deps.Transactions = h.store
			}

			rec := h.post(t, refreshForm("rt-lag", ""))
			if body := decodeRecorderJSON(t, rec); rec.Code != http.StatusBadRequest || body["error"] != "invalid_grant" {
				t.Fatalf("refresh: %d %v, want 400 invalid_grant", rec.Code, body)
			}
			if spent := storedRefresh(t, h.store, "rt-lag").ConsumedAt != nil; spent == tc.transactional {
				t.Errorf("spent = %t, want %t", spent, !tc.transactional)
			}
		})
	}
}
