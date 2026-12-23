package op_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authnpassword "github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const rsPairwiseClient = "uc-rp-pairwise"

// requestedSubjectFixture is a browser signed in as ucSubject at a pairwise
// OP with a retiring key, and a grant for ucClient (public subjects) and
// rsPairwiseClient.
type requestedSubjectFixture struct {
	*ucFixture
	active, retiring op.SigningKey
	// sub is what each client sees for ucSubject, read from an ID Token
	// the OP issued.
	sub map[string]string
}

func newRequestedSubjectFixture(t *testing.T) *requestedSubjectFixture {
	t.Helper()
	f := newSignedOutSubjectFixture(t, testkit.AutoConsentDriver{})
	p := f.open(ucClient)
	f.code(f.terminal(p, f.post(p, ucCredentials()))) //nolint:bodyclose // terminal closes the body.
	for _, id := range []string{ucClient, rsPairwiseClient} {
		code := f.code(f.authorize(id, url.Values{"prompt": {"none"}}))
		f.sub[id], _ = f.idToken(id, code)["sub"].(string)
	}
	if f.sub[ucClient] != ucSubject || f.sub[rsPairwiseClient] == "" || f.sub[rsPairwiseClient] == ucSubject {
		t.Fatalf("subjects = %v, want the raw one for %s only", f.sub, ucClient)
	}
	return f
}

// newSignedOutSubjectFixture is [newRequestedSubjectFixture] before the
// browser signs in, with driver rendering the prompts.
func newSignedOutSubjectFixture(t *testing.T, driver interaction.Driver) *requestedSubjectFixture {
	t.Helper()
	ctx := context.Background()
	clock := ucClock{now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	f := &requestedSubjectFixture{
		ucFixture: &ucFixture{t: t, st: inmem.New(inmem.WithClock(clock)), clock: clock, audit: &ucAuditSink{}},
		active:    testkit.NewSigningKey(t, "rs-active"),
		retiring:  testkit.NewSigningKey(t, "rs-retiring"),
		sub:       map[string]string{},
	}
	f.retiring.NotAfter = clock.now.Add(time.Hour)
	// The subject strategy is recorded on first use, so the OP is built on
	// the empty store.
	provider, err := op.New(
		op.WithIssuer(testkit.DefaultIssuer),
		op.WithStore(f.st),
		op.WithUserStore(f.st.Users()),
		op.WithKeyset(op.Keyset{f.active, f.retiring}),
		op.WithCookieKeys(testkit.NewCookieKey(t)),
		op.WithClock(clock),
		op.WithAuditLogger(slog.New(f.audit)),
		op.WithFeature(feature.PAR),
		op.WithPairwiseSubject([]byte("requested-subject-pairwise-salt-0123456789")),
		op.WithLoginFlow(op.LoginFlow{Primary: f.passwordStep()}),
		op.WithUI(op.DriverUI{Driver: driver}),
	)
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	secretHash, err := op.HashClientSecret(ucSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	for id, subjectType := range map[string]string{ucClient: "public", rsPairwiseClient: "pairwise"} {
		if err := f.st.RegisterClient(ctx, &store.Client{
			ID: id, SubjectType: subjectType, SecretHash: secretHash,
			RedirectURIs: []string{ucRedirect}, GrantTypes: []string{"authorization_code"},
			ResponseTypes: []string{"code"}, Scopes: []string{"openid", "profile"},
			TokenEndpointAuthMethod: "client_secret_basic",
		}); err != nil {
			t.Fatalf("RegisterClient %s: %v", id, err)
		}
		if err := f.st.Grants().Save(ctx, &store.Grant{
			ID: "grant-" + id, Subject: ucSubject, ClientID: id,
			Scope: []string{"openid", "profile"}, CreatedAt: clock.now, UpdatedAt: clock.now,
		}); err != nil {
			t.Fatalf("Save grant %s: %v", id, err)
		}
	}
	f.seedArgonUser()
	f.srv = httptest.NewTLSServer(provider)
	t.Cleanup(f.srv.Close)
	f.newBrowser()
	return f
}

// hint returns an expired ID Token for sub, signed by key for clientID.
func (f *requestedSubjectFixture) hint(key op.SigningKey, clientID, sub string) string {
	f.t.Helper()
	raw, err := tokens.SignIDToken(tokens.SigningKey{KeyID: key.KeyID, Signer: key.Signer}, tokens.IDTokenClaims{
		Issuer: testkit.DefaultIssuer, Subject: sub, Audience: []string{clientID},
		IssuedAt: f.clock.now.Add(-2 * time.Hour).Unix(), ExpiresAt: f.clock.now.Add(-time.Hour).Unix(),
	})
	if err != nil {
		f.t.Fatalf("SignIDToken: %v", err)
	}
	return raw
}

// push sends a silent request for clientID to /par.
func (f *requestedSubjectFixture) push(clientID string, extra url.Values) (int, map[string]any) {
	f.t.Helper()
	form := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {ucRedirect},
		"scope": {"openid profile"}, "state": {"state-uc"}, "nonce": {"nonce-uc"}, "prompt": {"none"},
		"code_challenge": {ucChallenge}, "code_challenge_method": {"S256"},
	}
	for k, vs := range extra {
		form[k] = vs
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, f.srv.URL+"/oidc/par", strings.NewReader(form.Encode()))
	if err != nil {
		f.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, ucSecret)
	resp, err := f.cl.Do(req)
	if err != nil {
		f.t.Fatalf("POST /par: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	body := map[string]any{}
	if err := json.Unmarshal(raw, &body); err != nil {
		f.t.Fatalf("/par status=%d body=%s: %v", resp.StatusCode, raw, err)
	}
	return resp.StatusCode, body
}

// silent runs a prompt=none request for clientID, by value or through /par,
// and returns the response parameters.
func (f *requestedSubjectFixture) silent(clientID string, pushed bool, extra url.Values) url.Values {
	f.t.Helper()
	if !pushed {
		values := url.Values{"prompt": {"none"}}
		for k, vs := range extra {
			values[k] = vs
		}
		return f.authorize(clientID, values).Query()
	}
	status, body := f.push(clientID, extra)
	requestURI, _ := body["request_uri"].(string)
	if status != http.StatusCreated || requestURI == "" {
		f.t.Fatalf("/par status=%d body=%v", status, body)
	}
	resp := f.do(http.MethodGet, f.srv.URL+"/oidc/auth?"+url.Values{
		"client_id": {clientID}, "request_uri": {requestURI},
	}.Encode(), "", nil)
	defer resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		dump, _ := io.ReadAll(resp.Body)
		f.t.Fatalf("authorize status=%d body=%s: %v", resp.StatusCode, dump, err)
	}
	return loc.Query()
}

// TestRequestedSubject_ComparedAsTheClientSeesIt asks silently for one
// End-User, by id_token_hint and by claims.id_token.sub, and requires a
// code only when the name is the sub the client itself receives. The
// OP-internal subject does not name anybody to a pairwise client.
func TestRequestedSubject_ComparedAsTheClientSeesIt(t *testing.T) {
	t.Parallel()
	f := newRequestedSubjectFixture(t)

	for _, clientID := range []string{ucClient, rsPairwiseClient} {
		for _, sub := range []string{f.sub[clientID], ucSubject, "somebody-else"} {
			byForm := map[string]url.Values{
				"id_token_hint": {"id_token_hint": {f.hint(f.active, clientID, sub)}},
				"claims":        {"claims": {fmt.Sprintf(`{"id_token":{"sub":{"value":%q}}}`, sub)}},
			}
			for form, extra := range byForm {
				for _, pushed := range []bool{false, true} {
					got := f.silent(clientID, pushed, extra)
					if sub == f.sub[clientID] {
						if got.Get("code") == "" {
							t.Errorf("%s %s sub=%q pushed=%t: %v, want a code", clientID, form, sub, pushed, got)
						}
					} else if got.Get("error") != "login_required" || got.Get("code") != "" {
						t.Errorf("%s %s sub=%q pushed=%t: %v, want login_required", clientID, form, sub, pushed, got)
					}
				}
			}
		}
	}
}

// TestIDTokenHint_VerifiedAgainstTheOPKeyset accepts a hint signed by a key
// that is being retired and refuses, at /authorize and /par, one signed by
// a key the OP does not hold.
func TestIDTokenHint_VerifiedAgainstTheOPKeyset(t *testing.T) {
	t.Parallel()
	f := newRequestedSubjectFixture(t)

	retiring := url.Values{"id_token_hint": {f.hint(f.retiring, ucClient, ucSubject)}}
	for _, pushed := range []bool{false, true} {
		if got := f.silent(ucClient, pushed, retiring); got.Get("code") == "" {
			t.Errorf("retiring key pushed=%t: %v, want a code", pushed, got)
		}
	}

	foreign := url.Values{"id_token_hint": {f.hint(testkit.NewSigningKey(t, f.active.KeyID), ucClient, ucSubject)}}
	if got := f.silent(ucClient, false, foreign); got.Get("error") != "invalid_request" || got.Get("code") != "" {
		t.Errorf("foreign key at /authorize: %v, want invalid_request", got)
	}
	if status, body := f.push(ucClient, foreign); status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Errorf("foreign key at /par: status=%d body=%v, want 400 invalid_request", status, body)
	}
}

// TestLockedSignIn_ReportsOnlyTheNamedAccountsUsername signs in from a fresh
// browser with a request that names one account. The prompt repeats
// login_hint only when it is that account's username and a verified
// id_token_hint, not a bare claim, names the account.
func TestLockedSignIn_ReportsOnlyTheNamedAccountsUsername(t *testing.T) {
	t.Parallel()
	f := newRequestedSubjectFixture(t)
	f.st.PutUserWithPassword(context.Background(), &store.User{Subject: "user-other"}, "other-user", []byte("unused"))
	f.newBrowser()

	for _, clientID := range []string{ucClient, rsPairwiseClient} {
		sub := f.sub[clientID]
		byHint := url.Values{"id_token_hint": {f.hint(f.active, clientID, sub)}}
		byClaim := url.Values{"claims": {fmt.Sprintf(`{"id_token":{"sub":{"value":%q}}}`, sub)}}
		for name, tc := range map[string]struct {
			named     url.Values
			loginHint string
			want      string
		}{
			"own username":           {byHint, ucUsername, ucUsername},
			"another user's":         {byHint, "other-user", ""},
			"unknown username":       {byHint, "nobody", ""},
			"claim, own username":    {byClaim, ucUsername, ""},
			"id_token_hint only":     {byHint, "", ""},
			"claim, another account": {byClaim, "other-user", ""},
		} {
			extra := url.Values{}
			for k, vs := range tc.named {
				extra[k] = vs
			}
			if tc.loginHint != "" {
				extra.Set("login_hint", tc.loginHint)
			}
			data := f.openAt(f.authorize(clientID, extra)).data()
			if data["username_hint"] != tc.want || data["id_token_hint_locked"] != true || data["id_token_hint_sub"] != sub {
				t.Errorf("%s, %s: prompt data %v, want username_hint %q locked to %q", clientID, name, data, tc.want, sub)
			}
		}
	}
}

// TestLockedSignIn_TypedUsernameIsHeldToTheLock names an account whose
// username has a direction control. The prompt leaves the username out, and
// typing it signs in to that account only: another account with the right
// password gets no code.
func TestLockedSignIn_TypedUsernameIsHeldToTheLock(t *testing.T) {
	t.Parallel()
	f := newSignedOutSubjectFixture(t, testkit.AutoConsentDriver{})
	const own, other = "al\u202Eice", "bo\u202Eb"
	hash, err := op.HashPassword(ucPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	f.st.PutUserWithPassword(t.Context(), &store.User{Subject: ucSubject}, own, hash)
	f.st.PutUserWithPassword(t.Context(), &store.User{Subject: "user-other"}, other, hash)

	for _, loginHint := range []string{own, other} {
		for _, typed := range []string{other, own} {
			f.newBrowser()
			page := f.openAt(f.authorize(ucClient, url.Values{
				"id_token_hint": {f.hint(f.active, ucClient, ucSubject)}, "login_hint": {loginHint},
			}))
			if data := page.data(); data["username_hint"] != "" || data["id_token_hint_locked"] != true {
				t.Errorf("login_hint=%+q: prompt data %+q, want a lock without a username", loginHint, data)
			}
			credentials := ucCredentials()
			credentials[authnpassword.UsernameFieldName] = typed
			got := f.terminal(page, f.post(page, credentials)).Query() //nolint:bodyclose // terminal closes the body.
			if signedIn := got.Get("code") != ""; signedIn != (typed == own) || !signedIn && got.Get("error") != "login_required" {
				t.Errorf("login_hint=%+q typed=%+q: %v", loginHint, typed, got)
			}
		}
	}
}

// TestLockedSignIn_HTMLPageFixesTheUsername is the same request on the
// bundled page: the known username is stated and read-only.
func TestLockedSignIn_HTMLPageFixesTheUsername(t *testing.T) {
	t.Parallel()
	f := newSignedOutSubjectFixture(t, interaction.HTMLDriver{})

	for loginHint, fixed := range map[string]bool{ucUsername: true, "nobody": false} {
		loc := f.authorize(ucClient, url.Values{
			"id_token_hint": {f.hint(f.active, ucClient, ucSubject)}, "login_hint": {loginHint},
		})
		resp := f.do(http.MethodGet, f.srv.URL+loc.Path, "", nil)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		stated := strings.Contains(string(body), "You are signing in as "+ucUsername+".")
		readOnly := strings.Contains(string(body), `value="`+ucUsername+`" readonly`)
		if stated != fixed || readOnly != fixed || strings.Contains(string(body), "nobody") {
			t.Errorf("login_hint=%s: stated=%t read-only=%t, want both %t\n%s", loginHint, stated, readOnly, fixed, body)
		}
	}
}
