package scenarios_test

// Catalog: test/scenarios/catalog/refresh.yaml (REF-024 .. REF-027)
// Spec: OIDC Core 1.0 §12.2 — a refreshed ID Token keeps the original sub

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const refreshSubjectChanged = "refresh.subject_changed"

func idTokenSub(t *testing.T, body map[string]any) any {
	t.Helper()
	idToken, _ := body["id_token"].(string)
	if idToken == "" {
		t.Fatalf("no id_token: %v", body)
	}
	return scenariokit.DecodeJWSClaims(t, idToken)["sub"]
}

// TestScenario_REF_024_DocumentChangeKeepsSub changes a client ID metadata
// document so that its users would get another sub. The chain opened before
// is refused, not switched, and works again once the document is back.
//
// Spec: OIDC Core 1.0 §12.2.
func TestScenario_REF_024_DocumentChangeKeepsSub(t *testing.T) {
	t.Parallel()

	const other = "https://other.example.com/cb"
	for name, tc := range map[string]struct {
		subjectType string
		member      string
		value       any
	}{
		"public to pairwise":     {"public", "subject_type", "pairwise"},
		"pairwise to public":     {"pairwise", "subject_type", "public"},
		"pairwise to other host": {"pairwise", "redirect_uris", []string{other}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newCDEnv(t, cdCfg{extra: []op.Option{op.WithPairwiseSubject(pwPairwiseSalt)}})
			srv := newCDServer(t, cdServerOpts{overrides: map[string]any{
				"grant_types":   []string{"authorization_code", "refresh_token"},
				"redirect_uris": []string{cdWebCB}, "subject_type": tc.subjectType,
			}})
			id := srv.url("/client.json")
			f, code := e.authorizeCode(t, id, cdRun{scope: "openid offline_access", redirect: cdWebCB})
			status, first := f.redeem(t, code, nil)
			requireTokens(t, status, first)
			refresh := func(body map[string]any) (int, map[string]any) {
				token, _ := body["refresh_token"].(string)
				return f.post(t, "/oidc/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {token}})
			}

			original := srv.opts.overrides[tc.member]
			srv.opts.overrides[tc.member] = tc.value
			e.clock.advance(2 * time.Minute)
			status, refused := refresh(first)
			if status != http.StatusBadRequest || refused["error"] != "invalid_grant" {
				t.Fatalf("refresh after the change: %d %v, want 400 invalid_grant", status, refused)
			}
			if got := len(e.eventsFor(refreshSubjectChanged, id)); got != 1 {
				t.Errorf("%s fired %d times, want 1", refreshSubjectChanged, got)
			}

			srv.opts.overrides[tc.member] = original
			e.clock.advance(2 * time.Minute)
			status, second := refresh(first)
			requireTokens(t, status, second)
			if was, is := idTokenSub(t, first), idTokenSub(t, second); was != is {
				t.Errorf("sub changed from %v to %v inside one refresh chain", was, is)
			}
		})
	}
}

// TestScenario_REF_025_SeedChangeKeepsSubPerChain applies a changed static client
// with SyncStaticClients and restarts the OP on the same store. The old chain is
// refused; a new authorization gets the new sub and keeps it.
//
// Spec: OIDC Core 1.0 §8.1 / §12.2.
func TestScenario_REF_025_SeedChangeKeepsSubPerChain(t *testing.T) {
	t.Parallel()

	const id = "static-pairwise"
	seed := func(callback string) op.PublicClient {
		return op.PublicClient{
			ID: id, RedirectURIs: []string{callback}, SubjectType: "pairwise",
			Scopes: []string{"openid", "offline_access"},
		}
	}
	start := func(callback string, extra ...op.Option) *testkit.Provider {
		return testkit.NewProvider(t, testkit.WithOptions(append(extra,
			op.WithPairwiseSubject(pwPairwiseSalt),
			op.WithStaticClients(seed(callback)),
		)...))
	}
	signIn := func(tk *testkit.Provider, callback string) map[string]any {
		pkce := scenariokit.NewPKCEPair("")
		flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID: id, RedirectURI: callback, Scope: "openid offline_access", PKCE: pkce,
		})
		got := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
			Code: flow.Code, RedirectURI: callback, Verifier: pkce.Verifier, Extra: url.Values{"client_id": {id}},
		})
		requireTokens(t, got.StatusCode, got.Raw)
		return got.Raw
	}
	refresh := func(tk *testkit.Provider, body map[string]any) scenariokit.TokenResponse {
		token, _ := body["refresh_token"].(string)
		return postRefreshTokenForm(t, tk, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {id},
		}, "", "")
	}

	before := start("https://rp.example.com/cb")
	old := signIn(before, "https://rp.example.com/cb")
	if _, err := op.SyncStaticClients(t.Context(), before.Store, seed("https://other.example.com/cb")); err != nil {
		t.Fatalf("SyncStaticClients: %v", err)
	}
	after := start("https://other.example.com/cb", op.WithStore(before.Store), op.WithUserStore(before.Store.Users()))

	if got := refresh(after, old); got.StatusCode != http.StatusBadRequest || got.Raw["error"] != "invalid_grant" {
		t.Errorf("old chain: %d %v, want 400 invalid_grant", got.StatusCode, got.Raw)
	}
	renewed := signIn(after, "https://other.example.com/cb")
	if idTokenSub(t, renewed) == idTokenSub(t, old) {
		t.Fatal("the moved client kept its sub: the test does not reach the rule")
	}
	if got := refresh(after, renewed); got.StatusCode != http.StatusOK || idTokenSub(t, got.Raw) != idTokenSub(t, renewed) {
		t.Errorf("new chain: %d %v, want its own sub kept", got.StatusCode, got.Raw)
	}
}

// issuedSubjectFixture signs a user in at a pairwise client and then moves
// the client to another host, so a projection would now yield another sub.
func issuedSubjectFixture(t *testing.T, format op.AccessTokenFormat) (tk *testkit.Provider, tokens scenariokit.TokenResponse, moved func()) {
	t.Helper()
	hash, err := op.HashClientSecret(opaqueClientSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	tk = testkit.NewProvider(t, testkit.WithOptions(
		op.WithAccessTokenFormat(format), op.WithFeature(feature.Introspect), op.WithPairwiseSubject(pwPairwiseSalt),
	))
	rp := tk.RegisterClient(t, testkit.ClientFixture{
		ID: opaqueClientID, SecretHash: hash, RedirectURIs: []string{opaqueCallback}, SubjectType: "pairwise",
		Scopes: []string{"openid", "offline_access"}, TokenEndpointAuthMethod: "client_secret_basic",
	})
	tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject})
	tokens = runOpaqueCodeFlow(t, tk, rp, "openid offline_access", nil)
	return tk, tokens, func() {
		rp.RedirectURIs = []string{"https://moved.example.com/cb"}
		if err := tk.Store.UpdateClient(t.Context(), rp); err != nil {
			t.Fatalf("UpdateClient: %v", err)
		}
	}
}

// readSubjects returns the sub /userinfo and introspection report for an
// access token.
func readSubjects(t *testing.T, tk *testkit.Provider, accessToken string) map[string]any {
	t.Helper()
	status, info, challenge := getUserInfo(t, tk, accessToken)
	if status != http.StatusOK {
		t.Fatalf("/userinfo = %d %s", status, challenge)
	}
	return map[string]any{"userinfo": info["sub"], "introspection": introspectedSub(t, tk, accessToken)}
}

func introspectedSub(t *testing.T, tk *testkit.Provider, token string) any {
	t.Helper()
	status, body := postIntrospect(t, tk, token, opaqueClientID, opaqueClientSecret)
	if status != http.StatusOK || body["active"] != true {
		t.Fatalf("/introspect = %d %v, want an active token", status, body)
	}
	return body["sub"]
}

// TestScenario_REF_026_LiveTokenKeepsIssuedSub reads the tokens after the
// client moved: every answer about the access token names the sub of the ID
// Token, and the refresh token, which no longer refreshes, is inactive.
//
// Spec: OIDC Core 1.0 §5.3.2 / RFC 7662 §2.2.
func TestScenario_REF_026_LiveTokenKeepsIssuedSub(t *testing.T) {
	t.Parallel()

	for _, format := range []op.AccessTokenFormat{op.AccessTokenFormatJWT, op.AccessTokenFormatOpaque} {
		t.Run(format.String(), func(t *testing.T) {
			t.Parallel()
			tk, tokens, move := issuedSubjectFixture(t, format)
			want := idTokenSub(t, tokens.Raw)
			move()
			got := readSubjects(t, tk, tokens.AccessToken)
			for reader, sub := range got {
				if sub != want {
					t.Errorf("%s: sub = %v, want the ID Token's %v", reader, sub, want)
				}
			}
			if status, body := postIntrospect(t, tk, tokens.RefreshToken, opaqueClientID, opaqueClientSecret); status != http.StatusOK || body["active"] != false {
				t.Errorf("refresh token introspection = %d %v, want inactive", status, body)
			}
		})
	}
}

// TestScenario_REF_027_RecordWithoutSubIsDerived reads an opaque access
// token whose record does not hold the sub it was issued with: the answer
// follows the client's current metadata.
//
// Spec: OIDC Core 1.0 §8.1.
func TestScenario_REF_027_RecordWithoutSubIsDerived(t *testing.T) {
	t.Parallel()

	tk, tokens, move := issuedSubjectFixture(t, op.AccessTokenFormatOpaque)
	issued := idTokenSub(t, tokens.Raw)
	rec, err := tk.Store.OpaqueAccessTokens().Find(t.Context(), tokens.AccessToken)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	const token = "opaque-access-token-without-issued-sub"
	old := *rec
	old.ID, old.IssuedSubject = token, ""
	if err := tk.Store.OpaqueAccessTokens().Save(t.Context(), &old); err != nil {
		t.Fatalf("Save: %v", err)
	}

	for reader, sub := range readSubjects(t, tk, token) {
		if sub != issued {
			t.Errorf("%s before the change: sub = %v, want %v", reader, sub, issued)
		}
	}
	move()
	got := readSubjects(t, tk, token)
	if got["userinfo"] == issued || got["userinfo"] == scenariokit.DefaultSubject || got["userinfo"] != got["introspection"] {
		t.Errorf("after the change: %v, want one new pairwise sub from both (issued %v)", got, issued)
	}
}
