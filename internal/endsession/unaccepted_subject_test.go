package endsession_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_EndsASessionOfAnUnacceptedSubject: a stored session whose
// subject has outer space signs nobody in, and both logout scopes still
// remove it and revoke what its subject holds.
func TestHandler_EndsASessionOfAnUnacceptedSubject(t *testing.T) {
	t.Parallel()

	const subject = "user-2 "
	for name, query := range map[string]url.Values{
		"all":     {},
		"current": {"logout_scope": {"current"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			h := newHarness(t)
			firstCookie, siblingID := h.issueSession(t)
			sessionCookie, currentID := addSiblingSession(t, h, firstCookie)
			row, err := h.store.Sessions().Find(ctx, currentID)
			if err != nil {
				t.Fatalf("Find: %v", err)
			}
			row.Subject = subject
			if err := h.store.Sessions().Save(ctx, row); err != nil {
				t.Fatalf("Save session: %v", err)
			}
			now := h.clock.now
			if err := h.store.Grants().Save(ctx, &store.Grant{
				ID: "grant-1", Subject: subject, ClientID: h.clientID, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("Save grant: %v", err)
			}
			if err := h.store.AccessTokens().Register(ctx, store.AccessTokenRecord{
				JTI: "jti-1", GrantID: "grant-1", Subject: subject, ClientID: h.clientID,
				IssuedAt: now, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("Register token: %v", err)
			}
			if _, err := h.sessionMgr.Resolve(ctx, sessionCookie); err == nil {
				t.Fatal("the session still signs its subject in")
			}

			page := h.doGET(t, query, sessionCookie)
			defer page.Body.Close()
			done := submitConfirmation(t, h, page, sessionCookie)
			defer done.Body.Close()
			if done.StatusCode != http.StatusOK {
				t.Fatalf("status=%d want 200", done.StatusCode)
			}
			if sessionLive(t, h, currentID) {
				t.Error("the session is still stored after the logout")
			}
			if got, want := sessionLive(t, h, siblingID), name == "current"; got != want {
				t.Errorf("sibling stored=%v want %v", got, want)
			}
			if ev := h.audit.find("session.destroyed"); ev == nil {
				t.Error("no session.destroyed event")
			}
			token, err := h.store.AccessTokens().Find(ctx, "jti-1")
			if err != nil {
				t.Fatalf("Find token: %v", err)
			}
			if !token.Revoked {
				t.Error("the subject's access token is still valid")
			}
		})
	}
}
