package endsession_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/op/store"
)

var hiddenField = regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`)

// submitRenderedForm renders the confirmation page under renderedFor and
// posts back exactly the fields it carries, under postedAs.
func submitRenderedForm(t *testing.T, h *harness, query url.Values, renderedFor, postedAs string) *http.Response {
	t.Helper()
	get := h.doGET(t, query, renderedFor)
	token := readConfirmCookie(get)
	form := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(readBody(t, get), -1) {
		form.Set(m[1], m[2])
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, h.endSessionPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://op.example.com")
	r.Host = "op.example.com"
	r.AddCookie(&http.Cookie{Name: cookie.SessionProfile.Name, Value: postedAs})
	r.AddCookie(&http.Cookie{Name: cookie.LogoutCSRFProfile.Name, Value: token})
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w.Result()
}

// TestHandler_CurrentScopeConfirmationIsForTheAccountShown: an account
// switch between the page and the click must not sign the other account out.
func TestHandler_CurrentScopeConfirmationIsForTheAccountShown(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	firstCookie, firstID := h.issueSession(t)
	secondCookie, secondID := addSiblingSession(t, h, firstCookie)
	current := url.Values{"logout_scope": {"current"}}

	resp := submitRenderedForm(t, h, current, firstCookie, secondCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("after a switch: status=%d want 400", resp.StatusCode)
	}
	for _, id := range []string{firstID, secondID} {
		if _, err := h.store.Sessions().Find(context.Background(), id); err != nil {
			t.Errorf("session %s after a refused confirmation: %v", id, err)
		}
	}

	resp = submitRenderedForm(t, h, current, secondCookie, secondCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same account: status=%d want 200", resp.StatusCode)
	}
	if _, err := h.store.Sessions().Find(context.Background(), secondID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("confirmed session still stored: %v", err)
	}
}

// TestHandler_AllScopeConfirmationSurvivesAccountSwitch: the page speaks for
// every account of the browser, whichever is active.
func TestHandler_AllScopeConfirmationSurvivesAccountSwitch(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	firstCookie, _ := h.issueSession(t)
	secondCookie, _ := addSiblingSession(t, h, firstCookie)
	resp := submitRenderedForm(t, h, url.Values{}, firstCookie, secondCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200", resp.StatusCode)
	}
}

// TestHandler_PostLogoutRedirectKeepsRegisteredQuery: state is added and the
// registered bytes stay as the RP wrote them.
func TestHandler_PostLogoutRedirectKeepsRegisteredQuery(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	const registered = "https://rp.example.com/after?z=a%20b&flag&a=1"
	if err := h.store.RegisterClient(context.Background(), &store.Client{
		ID:                      "client-query",
		RedirectURIs:            []string{"https://rp.example.com/cb"},
		PostLogoutRedirectURIs:  []string{registered},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		Scopes:                  []string{"openid"},
		TokenEndpointAuthMethod: "client_secret_basic",
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	resp := h.doGET(t, url.Values{
		"id_token_hint":            {h.signIDToken(t, func(c map[string]any) { c["aud"] = "client-query" })},
		"post_logout_redirect_uri": {registered},
		"state":                    {"s 1"},
	}, "")
	defer resp.Body.Close()
	if got, want := resp.Header.Get("Location"), registered+"&state=s+1"; got != want {
		t.Fatalf("Location=%q want %q", got, want)
	}
}

// oneRowFaultStore fails the delete of one session.
type oneRowFaultStore struct {
	store.SessionStore
	failID string
}

func (s *oneRowFaultStore) Delete(ctx context.Context, id string) error {
	if id == s.failID {
		return errors.New("session backend unavailable")
	}
	return s.SessionStore.Delete(ctx, id)
}

// TestHandler_PartialLogoutAuditsEachSession: a session that was destroyed is
// recorded as destroyed even when a sibling could not be.
func TestHandler_PartialLogoutAuditsEachSession(t *testing.T) {
	t.Parallel()
	var fault *oneRowFaultStore
	h := newHarness(t, withSessionStoreWrapper(func(s store.SessionStore) store.SessionStore {
		fault = &oneRowFaultStore{SessionStore: s}
		return fault
	}))
	firstCookie, firstID := h.issueSession(t)
	secondCookie, secondID := addSiblingSession(t, h, firstCookie)
	fault.failID = firstID

	resp := confirmScope(t, h, url.Values{}, secondCookie)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503", resp.StatusCode)
	}
	got := map[string][]string{}
	for _, ev := range h.audit.events {
		got[ev.Name] = append(got[ev.Name], ev.SessionID)
	}
	if ids := got["session.destroyed"]; len(ids) != 1 || ids[0] != secondID {
		t.Errorf("session.destroyed for %v, want [%s]", ids, secondID)
	}
	if ids := got["session.destroy_failed"]; len(ids) != 1 || ids[0] != firstID {
		t.Errorf("session.destroy_failed for %v, want [%s]", ids, firstID)
	}
}
