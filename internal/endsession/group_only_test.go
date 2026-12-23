package endsession_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
)

// groupReadFaultStore fails the chooser-group listing on demand.
type groupReadFaultStore struct {
	store.SessionStore
	err error
}

func (s *groupReadFaultStore) ListByChooserGroup(ctx context.Context, id string) ([]*store.Session, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.SessionStore.ListByChooserGroup(ctx, id)
}

func (h *harness) hintedLogout(t *testing.T) url.Values {
	t.Helper()
	return url.Values{"id_token_hint": {h.signIDToken(t, nil)}, "post_logout_redirect_uri": {h.postLogoutURI}}
}

// addSiblingFor adds a session of subject to cookieValue's chooser group and
// makes it the current one.
func addSiblingFor(t *testing.T, h *harness, cookieValue, subject string) (string, string) {
	t.Helper()
	out := establishAddAccount(t, h.sessionMgr, cookieValue, sessions.Login{Subject: subject, AuthTime: h.clock.now}, h.clock.now)
	return out.Cookie, out.SessionID
}

// dropCurrent leaves a cookie whose current session is gone and whose first
// session, of user-1, is live.
func dropCurrent(t *testing.T, h *harness) (cookieValue, siblingID string) {
	t.Helper()
	first, siblingID := h.issueSession(t)
	cookieValue, currentID := addSiblingSession(t, h, first)
	if err := h.store.Sessions().Delete(context.Background(), currentID); err != nil {
		t.Fatal(err)
	}
	return cookieValue, siblingID
}

// submitConfirmation posts the confirmation page's own fields back.
func submitConfirmation(t *testing.T, h *harness, page *http.Response, sessionCookie string) *http.Response {
	t.Helper()
	token := readConfirmCookie(page)
	form := url.Values{}
	for _, m := range hiddenFieldRE.FindAllStringSubmatch(readBody(t, page), -1) {
		form.Set(m[1], m[2])
	}
	return postConfirmation(h, form, token, sessionCookie)
}

func postConfirmation(h *harness, form url.Values, token, sessionCookie string) *http.Response {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, h.endSessionPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://op.example.com")
	r.AddCookie(&http.Cookie{Name: cookie.SessionProfile.Name, Value: sessionCookie})
	r.AddCookie(&http.Cookie{Name: cookie.LogoutCSRFProfile.Name, Value: token})
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w.Result()
}

// TestHandler_RetryFinishesAGroupLogout repeats a logout that answered 503
// after deleting only the session the cookie calls current.
func TestHandler_RetryFinishesAGroupLogout(t *testing.T) {
	t.Parallel()

	for name, breakGroup := range map[string]func(row *oneRowFaultStore, group *groupReadFaultStore, siblingID string) (repair func()){
		"sibling delete failed": func(row *oneRowFaultStore, _ *groupReadFaultStore, siblingID string) func() {
			row.failID = siblingID
			return func() { row.failID = "" }
		},
		"group read failed": func(_ *oneRowFaultStore, group *groupReadFaultStore, _ string) func() {
			group.err = context.DeadlineExceeded
			return func() { group.err = nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var row *oneRowFaultStore
			var group *groupReadFaultStore
			h := newHarness(t, withSessionStoreWrapper(func(s store.SessionStore) store.SessionStore {
				row = &oneRowFaultStore{SessionStore: s}
				group = &groupReadFaultStore{SessionStore: row}
				return group
			}))
			firstCookie, siblingID := h.issueSession(t)
			sessionCookie, _ := addSiblingSession(t, h, firstCookie)
			repair := breakGroup(row, group, siblingID)

			failed := confirmScope(t, h, url.Values{}, sessionCookie)
			failed.Body.Close()
			if failed.StatusCode != http.StatusServiceUnavailable || hasAnySessionCookie(failed) {
				t.Fatalf("status=%d cookies=%v, want 503 with the session cookie left alone", failed.StatusCode, failed.Cookies())
			}
			repair()

			retry := h.doGET(t, h.hintedLogout(t), sessionCookie)
			defer retry.Body.Close()
			if retry.StatusCode != http.StatusFound || !hasClearedSessionCookie(retry) {
				t.Errorf("retry status=%d cookies=%v, want 302 with the session cookie cleared", retry.StatusCode, retry.Cookies())
			}
			if sessionLive(t, h, siblingID) {
				t.Error("retry reports a completed sign-out while the sibling session is live")
			}
		})
	}
}

// TestHandler_GroupOnlyReadFaultIsNotAbsence keeps the 503 when the group of
// a gone current session cannot be read.
func TestHandler_GroupOnlyReadFaultIsNotAbsence(t *testing.T) {
	t.Parallel()

	var group *groupReadFaultStore
	h := newHarness(t, withSessionStoreWrapper(func(s store.SessionStore) store.SessionStore {
		group = &groupReadFaultStore{SessionStore: s}
		return group
	}))
	sessionCookie, _ := dropCurrent(t, h)
	group.err = errors.New("session backend unavailable")
	resp := h.doGET(t, h.hintedLogout(t), sessionCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || hasAnySessionCookie(resp) {
		t.Errorf("status=%d cookies=%v, want 503 with the session cookie left alone", resp.StatusCode, resp.Cookies())
	}
}

// TestHandler_GroupOnlyHintMustNameEverySibling asks the user when any live
// sibling belongs to another account, and the confirmation then ends them all.
func TestHandler_GroupOnlyHintMustNameEverySibling(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	firstCookie, firstID := h.issueSession(t)
	otherCookie, otherID := addSiblingFor(t, h, firstCookie, "user-2")
	sessionCookie, currentID := addSiblingFor(t, h, otherCookie, "user-3")
	if err := h.store.Sessions().Delete(context.Background(), currentID); err != nil {
		t.Fatal(err)
	}
	page := h.doGET(t, h.hintedLogout(t), sessionCookie)
	defer page.Body.Close()
	if page.StatusCode != http.StatusOK || !sessionLive(t, h, firstID) || !sessionLive(t, h, otherID) {
		t.Fatalf("status=%d, want the confirmation page with both sessions live", page.StatusCode)
	}

	done := submitConfirmation(t, h, page, sessionCookie)
	defer done.Body.Close()
	if done.StatusCode != http.StatusFound || !hasClearedSessionCookie(done) {
		t.Errorf("confirmation status=%d cookies=%v, want 302 with the session cookie cleared", done.StatusCode, done.Cookies())
	}
	if sessionLive(t, h, firstID) || sessionLive(t, h, otherID) {
		t.Error("a sibling is live after the confirmed logout")
	}
}

// TestHandler_GroupOnlyConfirmationBindsTheGroup refuses a form that names
// another chooser group.
func TestHandler_GroupOnlyConfirmationBindsTheGroup(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sessionCookie, siblingID := dropCurrent(t, h)
	page := h.doGET(t, url.Values{}, sessionCookie)
	defer page.Body.Close()
	token := readConfirmCookie(page)
	page.Body.Close()
	resp := postConfirmation(h, url.Values{
		"logout_csrf": {token}, "logout_scope_fingerprint": {"all"}, "chooser_group_id": {"another-group"},
	}, token, sessionCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !sessionLive(t, h, siblingID) {
		t.Errorf("status=%d sibling live=%v, want 400 with the sibling live", resp.StatusCode, sessionLive(t, h, siblingID))
	}
}

// TestHandler_GroupOnlyCurrentScopeLeavesSiblings: the account that scope
// means is already signed out, so nothing else may change.
func TestHandler_GroupOnlyCurrentScopeLeavesSiblings(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sessionCookie, siblingID := dropCurrent(t, h)
	query := h.hintedLogout(t)
	query.Set("logout_scope", "current")
	resp := h.doGET(t, query, sessionCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != h.postLogoutURI {
		t.Errorf("status=%d location=%q, want 302 to the relying party", resp.StatusCode, resp.Header.Get("Location"))
	}
	if hasAnySessionCookie(resp) {
		t.Errorf("session cookie rewritten although it still names a live group: %v", resp.Cookies())
	}
	if !sessionLive(t, h, siblingID) {
		t.Error("a current-scope logout ended a sibling")
	}
	if ev := h.audit.find("session.destroyed"); ev != nil {
		t.Errorf("session.destroyed emitted for %s", ev.SessionID)
	}
}

// TestHandler_FailedLogoutKeepsTheConfirmation re-submits the same form
// after a 503, and clears the confirmation once the logout succeeds.
func TestHandler_FailedLogoutKeepsTheConfirmation(t *testing.T) {
	t.Parallel()

	var fault *deleteFaultSessionStore
	h := newHarness(t, withSessionStoreWrapper(func(s store.SessionStore) store.SessionStore {
		fault = &deleteFaultSessionStore{SessionStore: s}
		return fault
	}))
	sessionCookie, sessionID := h.issueSession(t)
	page := h.doGET(t, url.Values{}, sessionCookie)
	defer func() { _ = page.Body.Close() }()
	token := readConfirmCookie(page)
	form := url.Values{}
	for _, m := range hiddenFieldRE.FindAllStringSubmatch(readBody(t, page), -1) {
		form.Set(m[1], m[2])
	}
	clearsConfirmation := func(resp *http.Response) bool {
		for _, c := range resp.Cookies() {
			if c.Name == cookie.LogoutCSRFProfile.Name && c.MaxAge < 0 {
				return true
			}
		}
		return false
	}

	fault.arm(context.DeadlineExceeded)
	failed := postConfirmation(h, form, token, sessionCookie)
	failed.Body.Close()
	if failed.StatusCode != http.StatusServiceUnavailable || clearsConfirmation(failed) {
		t.Fatalf("status=%d cookies=%v, want 503 with the confirmation cookie kept", failed.StatusCode, failed.Cookies())
	}
	fault.arm(nil)
	done := postConfirmation(h, form, token, sessionCookie)
	defer done.Body.Close()
	if done.StatusCode != http.StatusOK || !clearsConfirmation(done) {
		t.Errorf("status=%d cookies=%v, want 200 with the confirmation cookie cleared", done.StatusCode, done.Cookies())
	}
	if sessionLive(t, h, sessionID) {
		t.Error("session is live after the repeated confirmation")
	}
}
