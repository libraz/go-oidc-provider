package scenarios_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// generatorFailingFrom fails from its failFrom-th call on, counted since the last
// reset. Zero never fails.
type generatorFailingFrom struct{ calls, failFrom int }

func (g *generatorFailingFrom) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	g.calls++
	if g.failFrom != 0 && g.calls >= g.failFrom {
		return "", errors.New("subject service down")
	}
	return op.Subject("pub-" + in.InternalUserID), nil
}

// TestRefresh_GeneratorFaultKeepsTheToken fails the subject generator at each
// of its calls during a refresh. It is a fault of the OP's side, so the client
// gets server_error, no token is issued, the refresh token stays usable and the
// log names the cause once.
func TestRefresh_GeneratorFaultKeepsTheToken(t *testing.T) {
	t.Parallel()
	gen := &generatorFailingFrom{}
	var log bytes.Buffer
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithSubjectGenerator(gen), op.WithLogger(slog.New(slog.NewTextHandler(&log, nil)))))
	scenariokit.SeedSubject(t, tk, scenariokit.DefaultSubject)
	client := tk.RegisterClient(t, testkit.ClientFixture{
		ID: "generator-fault-rp", PublicClient: true,
		GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "offline_access"},
	})
	redirect := client.RedirectURIs[0]
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: client.ID, RedirectURI: redirect, Scope: "openid offline_access", PKCE: scenariokit.NewPKCEPair(""),
		Extra: url.Values{"prompt": {"consent"}},
	})
	token := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: redirect, Verifier: scenariokit.DefaultPKCEVerifier,
		Extra: url.Values{"client_id": {client.ID}},
	}).RefreshToken
	refresh := func(failFrom int) (status int, body map[string]any) {
		t.Helper()
		gen.calls, gen.failFrom = 0, failFrom
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tk.Issuer+"/oidc/token", strings.NewReader(url.Values{
			"grant_type": {"refresh_token"}, "client_id": {client.ID}, "refresh_token": {token},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		tk.OP.ServeHTTP(rec, req)
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %q: %v", rec.Body, err)
		}
		return rec.Code, body
	}

	status, body := refresh(0)
	if status != http.StatusOK {
		t.Fatalf("refresh: status %d %v", status, body)
	}
	calls := gen.calls
	if calls < 2 {
		t.Fatalf("the refresh called the generator %d times; this case needs a call after the first check", calls)
	}
	for failFrom := 1; failFrom <= calls; failFrom++ {
		token, _ = body["refresh_token"].(string)
		log.Reset()
		status, failed := refresh(failFrom)
		if got := strings.Count(log.String(), "subject service down"); got != 1 {
			t.Errorf("failure at call %d: the log names the cause %d times, want once: %s", failFrom, got, &log)
		}
		if status != http.StatusInternalServerError || failed["error"] != "server_error" {
			t.Errorf("failure at call %d: status %d %v, want 500 server_error", failFrom, status, failed["error"])
		}
		if failed["access_token"] != nil || failed["refresh_token"] != nil || failed["id_token"] != nil {
			t.Errorf("failure at call %d issued a token", failFrom)
		}
		if status, body = refresh(0); status != http.StatusOK {
			t.Fatalf("refresh after the failure at call %d: status %d %v, want 200", failFrom, status, body["error"])
		}
	}
}
