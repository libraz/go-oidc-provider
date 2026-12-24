package endsession_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/endsession"
	"github.com/libraz/go-oidc-provider/op/store"
)

// paddedGrants lists the grants of subject+" " with those of subject, as a
// database that ignores trailing spaces does.
type paddedGrants struct{ store.GrantStore }

func (s paddedGrants) ListBySubject(ctx context.Context, subject string) ([]*store.Grant, error) {
	others, err := s.GrantStore.ListBySubject(ctx, subject+" ")
	if err != nil {
		return nil, err
	}
	own, err := s.GrantStore.ListBySubject(ctx, subject)
	return append(others, own...), err
}

// TestHandler_LogoutLeavesTheGrantOfAnotherSubject signs user-1 out over a
// store that lists the grant of another subject with the user's own.
func TestHandler_LogoutLeavesTheGrantOfAnotherSubject(t *testing.T) {
	t.Parallel()

	h := mountVariant(newHarness(t), func(d *endsession.Deps) { d.Grants = paddedGrants{d.Grants} })
	sessionCookie, _ := h.issueSession(t)
	for id, subject := range map[string]string{"g-own": "user-1", "g-other": "user-1 "} {
		if err := h.store.Grants().Save(t.Context(), &store.Grant{
			ID: id, Subject: subject, ClientID: h.clientID, CreatedAt: h.clock.now, UpdatedAt: h.clock.now,
		}); err != nil {
			t.Fatalf("Grants.Save: %v", err)
		}
		if err := h.store.RefreshTokens().Save(t.Context(), &store.RefreshToken{
			ID: "rt-" + id, GrantID: id, Subject: subject, ClientID: h.clientID,
			CreatedAt: h.clock.now, ExpiresAt: h.clock.now.AddDate(0, 0, 1),
		}); err != nil {
			t.Fatalf("RefreshTokens.Save: %v", err)
		}
	}

	resp := h.doGET(t, h.hintedLogout(t), sessionCookie)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	for id, want := range map[string]bool{"g-own": true, "g-other": false} {
		rt, err := h.store.RefreshTokens().Find(t.Context(), "rt-"+id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("RefreshTokens.Find: %v", err)
		}
		if revoked := err != nil || rt.Revoked; revoked != want {
			t.Errorf("refresh token of %s revoked = %v, want %v", id, revoked, want)
		}
	}
}
