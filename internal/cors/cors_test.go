package cors_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/cors"
	"github.com/libraz/go-oidc-provider/internal/csrf"
)

// spyEmitter records every event the wrapper emits. It is the
// minimum surface a test needs to assert on the short-circuit
// (the strict preflight returns 204 directly and bypasses every
// inner handler / outer middleware below the wrapper).
type spyEmitter struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *spyEmitter) Emit(_ context.Context, ev audit.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *spyEmitter) snapshot() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]audit.Event, len(s.events))
	copy(out, s.events)
	return out
}

// nextOK returns a handler that responds 200 with a marker body so tests can
// verify the CORS wrapper called through to the next handler.
func nextOK() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("served"))
	})
}

func newAllow(t *testing.T, origins ...string) *csrf.Allowlist {
	t.Helper()
	a, err := csrf.NewAllowlist(origins)
	if err != nil {
		t.Fatalf("NewAllowlist: %v", err)
	}
	return a
}

func newReq(tb testing.TB, method, target string) *http.Request {
	tb.Helper()
	return httptest.NewRequestWithContext(context.Background(), method, target, http.NoBody)
}

func TestStrict_NoOrigin_PassThrough(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newReq(t, http.MethodGet, "/x"))
	if rec.Code != http.StatusOK {
		t.Errorf("status=%d want 200", rec.Code)
	}
	if rec.Body.String() != "served" {
		t.Errorf("body=%q want served", rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("ACAO must be absent on same-origin request")
	}
}

func TestStrict_Preflight_Allowed(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusNoContent {
		t.Errorf("status=%d want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("ACAO=%q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("ACAC=%q want true", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, OPTIONS" {
		t.Errorf("ACAM=%q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, Authorization, DPoP, X-CSRF-Token" {
		t.Errorf("ACAH=%q", got)
	}
	if got := rec.Header().Get("Access-Control-Max-Age"); got != "600" {
		t.Errorf("Max-Age=%q want 600", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Vary=%q want Origin", got)
	}
}

// TestStrict_Preflight_AdmitsOnlyTheRoutesMethods pins that a route's
// preflight offers the methods it was mounted with and no default.
func TestStrict_Preflight_AdmitsOnlyTheRoutesMethods(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		mount []string
		admit string
	}{
		{name: "DELETE left out", mount: []string{http.MethodGet, http.MethodPost}},
		{name: "DELETE listed", mount: []string{http.MethodGet, http.MethodPost, http.MethodDelete}, admit: "GET, POST, DELETE, OPTIONS"},
		{name: "no methods"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), tc.mount...)
			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
				r := newReq(t, http.MethodOptions, "/interaction/u")
				r.Header.Set("Origin", "https://app.example.com")
				r.Header.Set("Access-Control-Request-Method", method)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				want := http.StatusForbidden
				if slices.Contains(tc.mount, method) {
					want = http.StatusNoContent
				}
				if rec.Code != want {
					t.Errorf("%s: status=%d want %d", method, rec.Code, want)
				}
				if got := rec.Header().Get("Access-Control-Allow-Methods"); method == http.MethodDelete && got != tc.admit {
					t.Errorf("%s: ACAM=%q want %q", method, got, tc.admit)
				}
			}
		})
	}
}

// TestStrict_Preflight_CSRFTokenHeaderSurvivesIntersection pins the header
// name the interaction handler actually reads. The documented SPA pattern
// echoes the token in X-CSRF-Token, so a preflight requesting that header must
// see it echoed back: dropping it silently blocks every cross-origin consent
// submission in the browser.
func TestStrict_Preflight_CSRFTokenHeaderSurvivesIntersection(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/oidc/interaction/abc")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "content-type, x-csrf-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d want 204", rec.Code)
	}
	got := rec.Header().Get("Access-Control-Allow-Headers")
	if !strings.Contains(strings.ToLower(got), "x-csrf-token") {
		t.Errorf("ACAH=%q must retain x-csrf-token", got)
	}
}

// TestStrict_EchoesCanonicalOrigin pins that the echoed
// Access-Control-Allow-Origin is the canonical form the allowlist actually
// matched, not the raw request header. A raw echo would advertise an origin
// variant (uppercase host, explicit default port) that was never admitted.
func TestStrict_EchoesCanonicalOrigin(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)

	for _, raw := range []string{
		"https://APP.example.com",
		"https://app.example.com:443",
	} {
		r := newReq(t, http.MethodPost, "/oidc/token")
		r.Header.Set("Origin", raw)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)

		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
			t.Errorf("origin %q: ACAO=%q want canonical form", raw, got)
		}
	}
}

func TestStrict_Preflight_Rejected(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/oidc/token")
	r.Header.Set("Origin", "https://attacker.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status=%d want 403", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("ACAO must NOT be set for rejected origin (info leak)")
	}
	// Vary: Origin must still be present; the same URL might be allowed
	// for a different Origin and a shared cache would otherwise poison.
	if rec.Header().Get("Vary") != "Origin" {
		t.Error("Vary: Origin must be set even on rejection")
	}
}

func TestStrict_ActualRequest_Allowed_StampsCORS(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodPost, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusOK {
		t.Errorf("status=%d want 200 (next handler ran)", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("ACAO=%q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("ACAC=%q want true", got)
	}
	if rec.Header().Get("Vary") != "Origin" {
		t.Error("Vary: Origin missing")
	}
}

// TestStrict_ActualRequest_Allowed_ExposesNonceAndFapiHeaders pins the
// fix for the browser-side RFC 9449 §8 DPoP nonce-retry loop: a
// browser SPA cannot read a cross-origin response header without an
// explicit Access-Control-Expose-Headers grant, even when the header
// is present on the wire. WWW-Authenticate and x-fapi-interaction-id
// share the same defect for the same reason (error detail /
// correlation id readability).
func TestStrict_ActualRequest_Allowed_ExposesNonceAndFapiHeaders(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodPost, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	got := rec.Header().Get("Access-Control-Expose-Headers")
	for _, want := range []string{"DPoP-Nonce", "WWW-Authenticate", "x-fapi-interaction-id"} {
		if !strings.Contains(got, want) {
			t.Errorf("Access-Control-Expose-Headers=%q must contain %q", got, want)
		}
	}
}

// TestStrict_ActualRequest_Rejected_NoExposeHeaders confirms a
// disallowed origin gets no Access-Control-Expose-Headers, matching
// the "no CORS headers at all" posture applied to every other strict
// CORS header on a rejected origin.
func TestStrict_ActualRequest_Rejected_NoExposeHeaders(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodPost, "/oidc/token")
	r.Header.Set("Origin", "https://attacker.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "" {
		t.Errorf("Access-Control-Expose-Headers=%q must be absent for a rejected origin", got)
	}
}

func TestStrict_ActualRequest_Rejected_NoCORS_StillServes(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodPost, "/oidc/token")
	r.Header.Set("Origin", "https://attacker.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	// The OP still serves the response (the request might be a server-to-
	// server call that incidentally has Origin set) but the browser, on
	// seeing no ACAO, blocks the JS reader. This is the standard CORS
	// failure mode.
	if rec.Code != http.StatusOK {
		t.Errorf("status=%d want 200 (next still runs)", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("ACAO must NOT be set for rejected origin")
	}
}

func TestStrict_Preflight_BareOptionsPassesThrough(t *testing.T) {
	t.Parallel()

	// A plain OPTIONS without Access-Control-Request-Method is not a
	// preflight; it is a server-capabilities query that the inner handler
	// must answer.
	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/x")
	r.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Body.String() != "served" {
		t.Errorf("body=%q want served (next ran)", rec.Body.String())
	}
}

func TestStrict_NilAllowlist_DeniesAllCrossOrigin(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(nil, nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/x")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status=%d want 403 (nil allowlist denies all)", rec.Code)
	}
}

func TestPublic_StampsWildcardAndRunsHandler(t *testing.T) {
	t.Parallel()

	h := cors.NewPublic().Handler(nextOK())
	r := newReq(t, http.MethodGet, "/.well-known/openid-configuration")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusOK {
		t.Errorf("status=%d want 200", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("ACAO=%q want *", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("Public CORS must NOT advertise credentials (incompatible with *)")
	}
}

func TestPublic_PreflightAccepts(t *testing.T) {
	t.Parallel()

	h := cors.NewPublic().Handler(nextOK())
	r := newReq(t, http.MethodOptions, "/.well-known/openid-configuration")
	r.Header.Set("Origin", "https://anyone.example.com")
	r.Header.Set("Access-Control-Request-Method", "GET")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != http.StatusNoContent {
		t.Errorf("status=%d want 204", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("Public preflight must echo *")
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got == "" {
		t.Error("Allow-Methods must be set on public preflight")
	}
}

func TestStrict_Preflight_IntersectsRequestedHeaders(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "Content-Type, X-Pwn, Authorization, Cookie")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	got := rec.Header().Get("Access-Control-Allow-Headers")
	// Only the headers the OP actually accepts may be echoed.
	if !strings.Contains(got, "Content-Type") {
		t.Errorf("ACAH=%q must echo Content-Type", got)
	}
	if !strings.Contains(got, "Authorization") {
		t.Errorf("ACAH=%q must echo Authorization", got)
	}
	if strings.Contains(strings.ToLower(got), "x-pwn") {
		t.Errorf("ACAH=%q must NOT echo unsupported X-Pwn", got)
	}
	if strings.Contains(strings.ToLower(got), "cookie") {
		t.Errorf("ACAH=%q must NOT echo Cookie (forbidden header anyway)", got)
	}
}

func TestStrict_Preflight_NoRequestHeaders_FallsBackToStatic(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, Authorization, DPoP, X-CSRF-Token" {
		t.Errorf("ACAH=%q want full static list when ACRH absent", got)
	}
}

func TestStrict_Preflight_AllRequestedHeadersUnsupported(t *testing.T) {
	t.Parallel()

	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodOptions, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "X-Pwn, X-Other")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "" {
		t.Errorf("ACAH=%q want empty when no requested header is accepted", got)
	}
}

// TestStrict_Preflight_AllowedFiresAuditEvent pins the audit
// emission. The strict preflight short-circuit returns 204 directly
// and skips every handler / middleware mounted under the CORS
// wrapper; the audit signal makes the bypass visible to SOC tooling
// regardless of where the embedder placed their middleware in the
// chain.
func TestStrict_Preflight_AllowedFiresAuditEvent(t *testing.T) {
	t.Parallel()

	spy := &spyEmitter{}
	h := cors.NewStrict(newAllow(t, "https://app.example.com"), spy).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)

	r := newReq(t, http.MethodOptions, "/oidc/token")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d want 204", rec.Code)
	}

	got := spy.snapshot()
	if len(got) != 1 {
		t.Fatalf("emitter saw %d events, want 1: %#v", len(got), got)
	}
	if got[0].Name != "cors.preflight.allowed" {
		t.Errorf("event=%q want cors.preflight.allowed", got[0].Name)
	}
	if origin, _ := got[0].Extras["origin"].(string); origin != "https://app.example.com" {
		t.Errorf("extras.origin=%q want https://app.example.com", origin)
	}
}

// TestStrict_Preflight_RefusalAuditEvent requires a preflight from an
// origin outside the allowlist to leave one cors.origin_rejected record
// carrying only the bounded, sanitised origin. An allowed origin asking
// for a refused method is not an origin rejection and leaves none.
func TestStrict_Preflight_RefusalAuditEvent(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		origin string
		method string
		want   string
	}{
		{name: "origin outside the allowlist", origin: "https://attacker.example.com", method: "POST", want: "https://attacker.example.com"},
		{name: "refused origin and refused method", origin: "https://attacker.example.com", method: "PUT", want: "https://attacker.example.com"},
		{name: "opaque origin", origin: "null", method: "POST", want: "null"},
		{name: "control and quoting characters", origin: "https://a\nb\x1b\"c\\d\x7f\u00e9", method: "POST", want: "https://a?b??c?d???"},
		{name: "over-long origin", origin: "https://" + strings.Repeat("a", 4096), method: "POST", want: "https://" + strings.Repeat("a", 264)},
		{name: "allowed origin with a refused method", origin: "https://app.example.com", method: "PUT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spy := &spyEmitter{}
			h := cors.NewStrict(newAllow(t, "https://app.example.com"), spy).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)

			r := newReq(t, http.MethodOptions, "/oidc/token")
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Access-Control-Request-Method", tc.method)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d want 403", rec.Code)
			}
			got := spy.snapshot()
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("emitted %#v, want no event", got)
				}
				return
			}
			if len(got) != 1 || got[0].Name != "cors.origin_rejected" || got[0].Level != audit.LevelWarn {
				t.Fatalf("events=%#v want one cors.origin_rejected warning", got)
			}
			if len(got[0].Extras) != 1 || got[0].Extras["origin"] != tc.want {
				t.Errorf("extras=%v want only origin=%q", got[0].Extras, tc.want)
			}
		})
	}
}

// TestStrict_NonPreflightDoesNotFireAuditEvent confirms a regular
// (non-OPTIONS) cross-origin request fires no audit event, whether its
// origin is allowed or not — only the OPTIONS short-circuit branch is
// instrumented.
func TestStrict_NonPreflightDoesNotFireAuditEvent(t *testing.T) {
	t.Parallel()

	spy := &spyEmitter{}
	h := cors.NewStrict(newAllow(t, "https://app.example.com"), spy).HandlerWithMethods(nextOK(), http.MethodGet, http.MethodPost)

	for _, origin := range []string{"https://app.example.com", "https://attacker.example.com"} {
		r := newReq(t, http.MethodPost, "/oidc/token")
		r.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("origin=%s: status=%d want 200 (next handler ran)", origin, rec.Code)
		}
	}
	if got := spy.snapshot(); len(got) != 0 {
		t.Errorf("non-preflight emitted %d events, want 0: %#v", len(got), got)
	}
}

func TestStrict_VaryDeduplicatedWhenInnerAlreadySet(t *testing.T) {
	t.Parallel()

	// Inner handler stamps "Origin" into Vary as a single comma-joined
	// header. The CORS wrapper must observe the existing value and not
	// duplicate the entry.
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Vary", "Origin")
		w.WriteHeader(http.StatusOK)
	})
	h := cors.NewStrict(newAllow(t, "https://app.example.com"), nil).HandlerWithMethods(inner, http.MethodGet, http.MethodPost)
	r := newReq(t, http.MethodGet, "/x")
	r.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	got := rec.Header().Values("Vary")
	count := 0
	for _, v := range got {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "Origin") {
				count++
			}
		}
	}
	if count == 0 {
		t.Errorf("Vary missing Origin: %v", got)
	}
	if count > 1 {
		t.Errorf("Vary contains %d Origin entries: %v", count, got)
	}
}
