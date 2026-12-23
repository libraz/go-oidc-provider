// Package storednumbers checks, against a real store, what the OP returns for
// numbers in stored authorization_details.
package storednumbers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const (
	clientID     = "numbers-rp"
	clientSecret = "numbers-rp-secret-0123456789abcdefghijkl" //nolint:gosec // test fixture, not a credential
	redirectURI  = "https://rp.example.com/callback"
	subject      = "numbers-user"
	code         = "numbers-code-0123456789abcdefghijklmnopqrstuvwxyz"
	verifier     = "numbers-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	challenge    = "LCwOF_zRFSv2CvYxDSQnRq7qvK9bLQmIB0g9JQRT654"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

// RunRelease seeds a grant and a code whose details spell numbers as earlier
// versions stored them, then checks that the token response, introspection and
// the grant query spell each number the same way on every store. now is the
// time s runs on.
func RunRelease(t *testing.T, s store.Store, now time.Time) {
	t.Helper()
	ctx := t.Context()
	details := []map[string]any{{
		"type": "payment", "price": json.Number("10.50"), "limit": json.Number("1e2"),
		"huge": json.Number("1E300"), "id": json.Number("9223372036854775807"),
	}}
	const want = `[{"huge":1e+300,"id":9223372036854775807,"limit":100,"price":10.5,"type":"payment"}]`

	users := inmem.New()
	users.PutUser(ctx, &store.User{Subject: subject})
	p := testkit.NewProvider(t, testkit.WithClock(fixedClock(now)), testkit.WithOptions(
		op.WithStore(s), op.WithUserStore(users.Users()),
		op.WithFeature(feature.Introspect),
		op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{op.GrantActionQuery}}),
		op.WithAuthorizationDetailTypes(op.AuthorizationDetailType{
			Type:     "payment",
			Validate: func(context.Context, map[string]any, *store.Client) error { return nil },
		}),
		op.WithStaticClients(op.ConfidentialClient{
			ID: clientID, Secret: clientSecret, AuthMethod: op.AuthClientSecretBasic,
			RedirectURIs: []string{redirectURI}, Scopes: []string{"openid"},
		}),
	))
	if err := s.Grants().Save(ctx, &store.Grant{
		ID: "numbers-grant", Subject: subject, ClientID: clientID, Scope: []string{"openid"},
		AuthorizationDetails: details, CreatedAt: now, UpdatedAt: now, AuthTime: now,
	}); err != nil {
		t.Fatalf("save grant: %v", err)
	}
	if err := s.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
		ID: code, ClientID: clientID, Subject: subject, GrantID: "numbers-grant", RedirectURI: redirectURI,
		Scope: []string{"openid"}, CodeChallenge: challenge, CodeChallengeMethod: "S256", AuthTime: now,
		AuthorizationDetails: details, AuthorizationRecorded: true, CreatedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("save code: %v", err)
	}

	token := call(t, p, http.MethodPost, "/oidc/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier},
	})
	accessToken := ""
	if err := json.Unmarshal(token["access_token"], &accessToken); err != nil {
		t.Fatalf("token response %s: %v", token, err)
	}
	for where, body := range map[string]map[string]json.RawMessage{
		"token response": token,
		"introspection":  call(t, p, http.MethodPost, "/oidc/introspect", url.Values{"token": {accessToken}}),
		"grant query":    call(t, p, http.MethodGet, "/oidc/grant_management/numbers-grant", nil),
	} {
		if got := string(body["authorization_details"]); got != want {
			t.Errorf("%s: %s\nwant %s", where, got, want)
		}
	}
}

func call(t *testing.T, p *testkit.Provider, method, path string, form url.Values) map[string]json.RawMessage {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, p.Server.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.SetBasicAuth(clientID, clientSecret)
	resp, err := p.Server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: status %d, body %s, %v", method, path, resp.StatusCode, body, err)
	}
	return body
}
