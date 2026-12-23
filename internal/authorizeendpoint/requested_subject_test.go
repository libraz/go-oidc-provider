package authorizeendpoint_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// requestedSubjectFlow is a browser signed in as "user-entry" with a
// second account, "user-sibling", in the same chooser group.
type requestedSubjectFlow struct {
	*e2eFlow
	fix  *chooserFreshnessFixture
	base *url.URL
}

func newRequestedSubjectFlow(t *testing.T, siblingAge time.Duration, signedIn bool) *requestedSubjectFlow {
	t.Helper()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	fix := newChooserFreshnessFixture(t, sessions.Login{
		Subject: "user-sibling", AuthTime: now.Add(-siblingAge), ACR: chooserStrongACR, AMR: []string{"pwd"},
	}, op.WithFeature(feature.PAR))
	ctx := context.Background()
	for _, subject := range []string{"user-entry", "user-sibling", "user-nobody"} {
		fix.tk.Store.PutUser(ctx, &store.User{Subject: subject})
		if err := fix.tk.Store.Grants().Save(ctx, &store.Grant{
			ID: "grant-" + subject, Subject: subject, ClientID: fix.clientID,
			Scope: []string{"openid", "profile", "email"}, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("Save grant: %v", err)
		}
	}
	base, err := url.Parse(fix.tk.Server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	if signedIn {
		fix.cl.Jar.SetCookies(base, []*http.Cookie{{
			Name: cookie.SessionProfile.Name, Value: fix.entry.Cookie, Path: "/", Secure: true, HttpOnly: true,
		}})
	}
	rp := &store.Client{ID: fix.clientID, RedirectURIs: []string{fix.redirect}}
	return &requestedSubjectFlow{
		e2eFlow: &e2eFlow{tk: fix.tk, client: fix.cl, rp: rp, secret: "rp-secret"},
		fix:     fix,
		base:    base,
	}
}

// sessionCookie is the session cookie the browser holds.
func (f *requestedSubjectFlow) sessionCookie() string {
	if c := findCookie(f.client.Jar.Cookies(f.base), cookie.SessionProfile.Name); c != nil {
		return c.Value
	}
	return ""
}

// subjectValues adds a claims.id_token.sub constraint to the canonical
// request.
func (f *requestedSubjectFlow) subjectValues(t *testing.T, constraint map[string]any) url.Values {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"id_token": map[string]any{"sub": constraint}})
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	values := f.values()
	values.Set("claims", string(raw))
	return values
}

// push sends values to /par and returns the by-reference request.
func (f *requestedSubjectFlow) push(t *testing.T, values url.Values) url.Values {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		f.tk.Server.URL+"/oidc/par", strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("NewRequest /par: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(f.rp.ID, f.secret)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatalf("POST /par: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		dump, _ := io.ReadAll(resp.Body)
		t.Fatalf("/par status=%d body=%s", resp.StatusCode, dump)
	}
	uri, _ := decodeMap(t, resp)["request_uri"].(string)
	return url.Values{"client_id": {f.rp.ID}, "request_uri": {uri}}
}

// TestEndToEnd_RequestedSubject drives a request naming one End-User
// against every account state the browser can be in. A code is issued for
// the named account or not at all.
func TestEndToEnd_RequestedSubject(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		current, sibling, source, prompt string
		maxAge                           bool
	}{
		{"other", "fresh", "value", "none", false},
		{"other", "none", "value", "none", false},
		{"other", "fresh", "value", "", false},
		{"other", "stale", "value", "", true},
		{"none", "none", "par", "select_account", true},
		{"other", "stale", "values", "select_account", false},
		{"match", "none", "par", "login", false},
		{"none", "none", "values", "login", false},
		{"other", "fresh", "values", "login", true},
		{"other", "stale", "par", "login", true},
		{"other", "stale", "values", "none", true},
		{"match", "none", "par", "none", true},
		{"none", "none", "par", "", false},
		{"match", "none", "value", "select_account", true},
		{"match", "none", "values", "", false},
		{"other", "fresh", "par", "select_account", true},
		{"none", "none", "value", "login", false},
		{"none", "none", "par", "none", false},
	} {
		t.Run(fmt.Sprintf("current=%s,sibling=%s,%s,prompt=%s,max_age=%v",
			tc.current, tc.sibling, tc.source, tc.prompt, tc.maxAge), func(t *testing.T) {
			t.Parallel()

			var age time.Duration
			if tc.sibling == "stale" {
				age = 2 * time.Hour
			}
			f := newRequestedSubjectFlow(t, age, tc.current != "none")
			want := "user-nobody"
			switch {
			case tc.current == "match":
				want = "user-entry"
			case tc.sibling != "none":
				want = "user-sibling"
			}
			constraint := map[string]any{"value": want}
			if tc.source == "values" {
				constraint = map[string]any{"values": []string{"user-absent", want}}
			}
			values := f.subjectValues(t, constraint)
			if tc.prompt != "" {
				values.Set("prompt", tc.prompt)
			}
			if tc.maxAge {
				values.Set("max_age", "60")
			}
			if tc.source == "par" {
				values = f.push(t, values)
			}
			signedIn := want != "user-nobody"
			needsLogin := !signedIn || tc.prompt == "login" || (tc.maxAge && tc.sibling == "stale")

			before := f.sessionCookie()
			loc := f.authorize(t, values)
			code := loc.Query().Get("code")
			switch {
			case needsLogin && tc.prompt == "none":
				if got := loc.Query().Get("error"); got != "login_required" || code != "" {
					t.Fatalf("redirect %s, want login_required", loc)
				}
				return
			case needsLogin:
				if code != "" {
					t.Fatalf("a code was issued without the named account signing in: %s", loc)
				}
				code = f.completeLogin(t, loc, want)
			case code == "":
				t.Fatalf("redirect %s, want a code: the named account is signed in", loc)
			case f.sessionCookie() != before:
				t.Error("a mint without interaction switched the browser's current account")
			}
			if got := f.exchange(t, code)["sub"]; got != want {
				t.Errorf("id_token sub=%v want %q", got, want)
			}
		})
	}
}

// TestEndToEnd_RequestedSubject_OtherAccountSignsIn signs a different
// account in than the request names. With nobody matching on the browser
// the request ends as login_required; with a matching session the factor
// itself is held to that account. Neither issues a code or a session.
func TestEndToEnd_RequestedSubject_OtherAccountSignsIn(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, want string
		status     int
		errorCode  string
	}{
		{"nobody matches", "user-nobody", http.StatusFound, "login_required"},
		{"a sibling matches", "user-sibling", http.StatusBadRequest, ""},
		{"the current account matches", "user-entry", http.StatusBadRequest, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newRequestedSubjectFlow(t, 0, true)
			values := f.subjectValues(t, map[string]any{"value": tc.want})
			values.Set("prompt", "login")
			before := f.sessionCookie()
			interactionURL := f.interactionURL(f.authorize(t, values))
			resp, csrf := f.submitSubject(t, interactionURL, "user-intruder")
			defer resp.Body.Close()
			final := completeConsentIfPrompted(t, f.client, interactionURL, f.tk.Issuer, csrf, resp)
			defer final.Body.Close()
			if final.StatusCode != tc.status {
				t.Fatalf("status=%d want %d", final.StatusCode, tc.status)
			}
			if tc.errorCode != "" {
				requireRedirectError(t, final, tc.errorCode)
			}
			if f.sessionCookie() != before {
				t.Error("the refused sign-in replaced the browser's session")
			}
		})
	}
}

// requestedSubjectHarness is a handler that verifies id_token_hint and
// projects each account to "pw-"+subject, with "user-a" current and
// "user-b" beside it in the chooser group.
type requestedSubjectHarness struct {
	*testHarness
	key    keys.Entry
	cookie string
}

func newRequestedSubjectHarness(t *testing.T, project func(context.Context, string, *store.Client) (string, error)) *requestedSubjectHarness {
	t.Helper()
	entry, err := keys.GenerateES256("op-kid")
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	set, err := keys.NewSet([]keys.Entry{entry})
	if err != nil {
		t.Fatalf("NewSet: %v", err)
	}
	h := newHarness(t, func(d *authorizeendpoint.Deps) {
		d.ExtensionPolicy = authorize.ExtensionPolicy{IDTokenHintKeys: set, Issuer: "https://op.example.com"}
		d.ClaimsParameterEnabled = true
		d.SubjectProjector = project
	})
	for _, subject := range []string{"user-a", "user-b"} {
		if err := h.store.Grants().Save(context.Background(), &store.Grant{
			ID: "grant-" + subject, Subject: subject, ClientID: "client-1", Scope: []string{"openid", "profile"},
			CreatedAt: h.clock.now, UpdatedAt: h.clock.now,
		}); err != nil {
			t.Fatalf("Save grant: %v", err)
		}
	}
	first := establishFresh(t, h.sessionMgr, sessions.Login{Subject: "user-a", AuthTime: h.clock.now}, h.clock.now)
	establishAddAccount(t, h.sessionMgr, first.Cookie, sessions.Login{Subject: "user-b", AuthTime: h.clock.now}, h.clock.now)
	return &requestedSubjectHarness{testHarness: h, key: entry, cookie: first.Cookie}
}

func prefixProjector(_ context.Context, raw string, client *store.Client) (string, error) {
	if client == nil || client.ID != "client-1" {
		return "", errors.New("projected for the wrong client")
	}
	return "pw-" + raw, nil
}

func (h *requestedSubjectHarness) hint(t *testing.T, sub, aud string) string {
	t.Helper()
	raw, err := tokens.SignIDToken(tokens.FromInternalEntry(h.key), tokens.IDTokenClaims{
		Issuer: "https://op.example.com", Subject: sub, Audience: []string{aud}, IssuedAt: 1, ExpiresAt: 2,
	})
	if err != nil {
		t.Fatalf("SignIDToken: %v", err)
	}
	return raw
}

// silent issues a prompt=none request with hint and returns the redirect.
func (h *requestedSubjectHarness) silent(t *testing.T, hint string) url.Values {
	t.Helper()
	values := goodAuthorizeValues()
	values.Set("prompt", "none")
	values.Set("id_token_hint", hint)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, h.authorizePath+"?"+values.Encode(), http.NoBody)
	r.AddCookie(&http.Cookie{Name: cookie.SessionProfile.Name, Value: h.cookie})
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	resp := w.Result()
	defer resp.Body.Close()
	return mustParseLocation(t, resp).Query()
}

// TestAuthorize_IDTokenHintSelectsTheProjectedAccount compares the hint's
// sub with what each account looks like to the client, so a pairwise value
// matches and the OP-internal subject does not.
func TestAuthorize_IDTokenHintSelectsTheProjectedAccount(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, sub, aud, subject, wantError string }{
		{"current account", "pw-user-a", "client-1", "user-a", ""},
		{"sibling account", "pw-user-b", "client-1", "user-b", ""},
		{"nobody signed in here", "pw-user-c", "client-1", "", "login_required"},
		{"the OP-internal subject", "user-a", "client-1", "", "login_required"},
		{"issued to another client", "pw-user-a", "client-2", "", "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRequestedSubjectHarness(t, prefixProjector)
			got := h.silent(t, h.hint(t, tc.sub, tc.aud))
			if got.Get("error") != tc.wantError {
				t.Fatalf("error=%q want %q", got.Get("error"), tc.wantError)
			}
			if tc.wantError != "" {
				if got.Get("code") != "" {
					t.Error("a code accompanied the refusal")
				}
				return
			}
			code, err := h.store.AuthorizationCodes().Find(context.Background(), got.Get("code"))
			if err != nil {
				t.Fatalf("Find code: %v", err)
			}
			if code.Subject != tc.subject {
				t.Errorf("code subject=%q want %q", code.Subject, tc.subject)
			}
		})
	}
}

// TestAuthorize_SubjectProjectionFaultIsServerError reports a projector
// that could not answer as the OP's fault, not as a missing login.
func TestAuthorize_SubjectProjectionFaultIsServerError(t *testing.T) {
	t.Parallel()

	h := newRequestedSubjectHarness(t, func(context.Context, string, *store.Client) (string, error) {
		return "", errors.New("projection backend down")
	})
	if got := h.silent(t, h.hint(t, "pw-user-a", "client-1")); got.Get("error") != "server_error" || got.Get("code") != "" {
		t.Errorf("redirect %v, want server_error", got)
	}
}

// TestInteraction_IDTokenHintProjectsTheBoundSubject completes a sign-in
// under a hint: the account that signs in is projected before it is
// compared with the hint.
func TestInteraction_IDTokenHintProjectsTheBoundSubject(t *testing.T) {
	t.Parallel()

	for subject, wantError := range map[string]string{"user-c": "", "user-d": "login_required"} {
		h := newRequestedSubjectHarness(t, prefixProjector)
		values := goodAuthorizeValues()
		values.Set("id_token_hint", h.hint(t, "pw-user-c", "client-1"))
		resp := doAuthorizeGET(t, h.testHarness, values)
		resp.Body.Close()
		start := interactionStart{
			uid:           strings.TrimPrefix(resp.Header.Get("Location"), h.interactionPth+"/"),
			interactionCk: findCookie(resp.Cookies(), cookie.InteractionProfile.Name),
		}
		page := doInteractionGet(t, h.testHarness, start)
		ref, csrfCookie := readPromptStateRef(t, page)
		page.Body.Close()
		final := postSubmission(t, h.testHarness, start, csrfCookie, interaction.FormSubmission{
			StateRef: ref, Values: map[string]string{testkit.SubjectFieldName: subject},
		}).Result()
		got := mustParseLocation(t, final).Query()
		final.Body.Close()
		if got.Get("error") != wantError || (got.Get("code") != "") != (wantError == "") {
			t.Errorf("sign-in as %s: redirect %v, want error %q", subject, got, wantError)
		}
	}
}
