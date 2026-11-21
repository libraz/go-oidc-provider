package authorizeendpoint_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/internal/cookie"
)

// TestOutbound_SeeOtherHeaders pins the outbound hop: a 303 to the
// upstream carrying no-store and no-referrer, issued after the record
// moved to the redirect step.
func TestOutbound_SeeOtherHeaders(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, h.interactionPth+"/"+start.uid, nil)
	req.AddCookie(start.interactionCk)
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("status=%d want 303 body=%s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil || loc.Scheme != "https" || loc.Host != upstreamHost {
		t.Fatalf("Location=%q, want the upstream URL", rr.Header().Get("Location"))
	}
	if got := rr.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Errorf("Cache-Control=%q want no-store", got)
	}
	if got := rr.Header().Get("Pragma"); got != "no-cache" {
		t.Errorf("Pragma=%q want no-cache", got)
	}
	if got := rr.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy=%q want no-referrer", got)
	}
	rec, err := h.store.Interactions().Find(context.Background(), start.uid)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if rec.Step != "auth.redirect" {
		t.Errorf("persisted Step=%q want auth.redirect", rec.Step)
	}
}

// TestOutbound_PersistFailure_NoLocation pins that the browser does not
// leave for the upstream when the pending callback could not be saved.
func TestOutbound_PersistFailure_NoLocation(t *testing.T) {
	t.Parallel()

	h := newCallbackHarness(t)
	start := startInteractionFlow(t, h.testHarness)
	h.interactions.conflictOnce.Store(true)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, h.interactionPth+"/"+start.uid, nil)
	req.AddCookie(start.interactionCk)
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)

	if rr.Code >= 300 && rr.Code < 400 {
		t.Fatalf("status=%d, want no redirect when the save failed", rr.Code)
	}
	if v := rr.Header().Get("Location"); v != "" {
		t.Fatalf("Location=%q on a failed save", v)
	}
	if strings.Contains(rr.Body.String(), upstreamHost) {
		t.Error("the response body names the upstream URL")
	}
}

// TestOutbound_SPA_RedirectEnvelope pins that the SPA state route turns
// the outbound 303 into the redirect envelope, and that the callback
// then resumes at the login mount, where /authorize sends the browser.
func TestOutbound_SPA_RedirectEnvelope(t *testing.T) {
	t.Parallel()

	const loginMount = "/login"
	h := newCallbackHarness(t, func(d *authorizeendpoint.Deps) {
		d.SPALoginMount = loginMount
	})
	resp := doAuthorizeGET(t, h.testHarness, goodAuthorizeValues())
	defer func() { _ = resp.Body.Close() }()
	uid := strings.TrimPrefix(resp.Header.Get("Location"), loginMount+"/")
	var ck *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == cookie.InteractionProfile.Name {
			ck = c
		}
	}
	if resp.StatusCode != http.StatusFound || uid == "" || ck == nil {
		t.Fatalf("authorize status=%d Location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, loginMount+"/state/"+uid, nil)
	req.AddCookie(ck)
	rr := httptest.NewRecorder()
	h.handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 body=%s", rr.Code, rr.Body.String())
	}
	if v := rr.Header().Get("Location"); v != "" {
		t.Errorf("Location=%q, want the target in the envelope only", v)
	}
	if got := rr.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Errorf("Cache-Control=%q want no-store", got)
	}
	var envelope struct {
		Type     string `json:"type"`
		Location string `json:"location"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rr.Body.String())
	}
	loc, err := url.Parse(envelope.Location)
	if envelope.Type != "redirect" || err != nil || loc.Host != upstreamHost {
		t.Fatalf("envelope=%+v, want a redirect to the upstream", envelope)
	}

	cb := doCallback(h, http.MethodGet, callbackKind, goodCallbackQuery(loc.Query().Get("state")), ck)
	if cb.Code != http.StatusSeeOther || cb.Header().Get("Location") != loginMount+"/"+uid {
		t.Fatalf("callback status=%d Location=%q, want 303 to %s/%s", cb.Code, cb.Header().Get("Location"), loginMount, uid)
	}
}
