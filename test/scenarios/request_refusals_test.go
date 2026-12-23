package scenarios_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestAuthorize_RefusesARepeatedParameterBesideARequestObject repeats one
// parameter outside the signed request object, with the same value.
func TestAuthorize_RefusesARepeatedParameterBesideARequestObject(t *testing.T) {
	t.Parallel()
	f := newJARFixture(t)
	plain := f.authorizeGet(t, url.Values{"client_id": {f.clientID}, "request": {f.signES256(t, f.happyClaims())}})
	t.Cleanup(func() { _ = plain.Body.Close() })
	expectInteractionRedirect(t, plain)
	for _, name := range []string{"client_id", "response_type", "redirect_uri", "scope", "state", "nonce", "request"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims := f.happyClaims()
			form := url.Values{"client_id": {f.clientID}, "request": {f.signES256(t, claims)}}
			value := form.Get(name)
			if value == "" {
				value, _ = claims[name].(string)
			}
			form[name] = []string{value, value}
			resp := f.authorizeGet(t, form)
			defer resp.Body.Close()
			expectJARError(t, resp, "invalid_request")
		})
	}
}

// TestAuthorize_HoldsDetailLocationsToTheRegisteredResources sends the request
// straight to /authorize, which FAPI-CIBA allows for a code flow beside it.
func TestAuthorize_HoldsDetailLocationsToTheRegisteredResources(t *testing.T) {
	t.Parallel()
	const registered, other = "https://api.example.com/", "https://other.example.com/"
	for name, opts := range map[string][]op.Option{
		"FAPI":       {op.WithProfile(profile.FAPICIBA), op.WithFeature(feature.DPoP), op.WithDPoPNonceSource(stubCIBADPoPNonceSource{})},
		"no profile": nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := append([]op.Option{op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}), acceptAnyRARDetail()}, opts...)
			tk := testkit.NewProvider(t, testkit.WithOptions(opts...))
			//nolint:gosec // G101: test fixture, not a real credential.
			client := tk.RegisterClient(t, testkit.ClientFixture{
				ID: "rp-locations", TokenEndpointAuthMethod: "private_key_jwt", JWKs: newPKJWTKeypair(t, "rp-locations").PublicJWKSet(t),
				RedirectURIs: []string{"https://rp.testkit.invalid/callback"}, Scopes: []string{"openid"}, Resources: []string{registered},
			})
			for _, location := range []string{registered, other} {
				flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
					ClientID: client.ID, RedirectURI: client.RedirectURIs[0], Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
					Extra: url.Values{"authorization_details": {`[{"type":"` + rarType + `","locations":["` + location + `"]}]`}},
				})
				want := ""
				if location == other && name == "FAPI" {
					want = "invalid_authorization_details"
				}
				if flow.Error != want || (flow.Code == "") != (want != "") {
					t.Errorf("location %s: %+v, want error %q", location, flow, want)
				}
			}
		})
	}
}

// TestAuthorize_AnswersAGrantIDNoStoreHolds asks to change a grant whose id
// the OP could never have issued.
func TestAuthorize_AnswersAGrantIDNoStoreHolds(t *testing.T) {
	t.Parallel()
	e := newGMEnv(t, false)
	for _, action := range []string{"replace", "merge"} {
		for name, tc := range map[string]struct{ id, want string }{
			"unknown":       {"never-issued", "invalid_grant"},
			"too long":      {strings.Repeat("g", 256), "invalid_grant"},
			"NUL":           {"g\x00", "invalid_request"},
			"invalid UTF-8": {"g\xff", "invalid_request"},
		} {
			flow := scenariokit.RunCodeFlow(t, e.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
				ClientID: gmClientID, RedirectURI: gmCallback, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
				Extra: url.Values{"grant_management_action": {action}, "grant_id": {tc.id}},
			})
			if flow.Code != "" || flow.Error != tc.want {
				t.Errorf("%s, %s: %+v, want %s", action, name, flow, tc.want)
			}
		}
	}
}

// overlongPrompt asks for an answer under a prompt type no store holds.
func overlongPrompt() (interaction.Step, error) {
	return interaction.Step{Prompt: &interaction.Prompt{Type: strings.Repeat("p", 65)}}, nil
}

type overlongPage struct{}

func (overlongPage) Name() string                   { return "myorg.overlong.page" }
func (overlongPage) Trigger() op.InteractionTrigger { return op.TriggerAfterAuthn }

func (overlongPage) Begin(context.Context, op.BeginInput) (interaction.Step, error) {
	return overlongPrompt()
}

func (overlongPage) Continue(context.Context, op.ContinueInput) (interaction.Step, error) {
	return interaction.Step{}, nil
}

// overlongBegin and overlongContinue are login steps whose Prompts names only
// types a store holds.
type overlongBegin struct{ testkit.SubjectAuthenticator }

func (overlongBegin) Begin(context.Context, op.BeginInput) (interaction.Step, error) {
	return overlongPrompt()
}

type overlongContinue struct{ testkit.SubjectAuthenticator }

func (overlongContinue) Continue(context.Context, op.ContinueInput) (interaction.Step, error) {
	return overlongPrompt()
}

// TestInteraction_LogNamesTheStepWithAnUnusablePromptType ends an attempt on
// the extension's defect and reads the operator's log.
func TestInteraction_LogNamesTheStepWithAnUnusablePromptType(t *testing.T) {
	t.Parallel()
	primary := op.ExternalStep{Authenticator: testkit.SubjectAuthenticator{}, KindLabel: "myorg.primary"}
	for name, opt := range map[string]op.Option{
		"myorg.overlong.page": op.WithInteractions(overlongPage{}),
		"myorg.overlong.begin": op.WithLoginFlow(op.LoginFlow{Primary: primary, Rules: []op.Rule{
			op.RuleAlways(op.ExternalStep{Authenticator: overlongBegin{}, KindLabel: "myorg.overlong.begin"}),
		}}),
		"myorg.overlong.continue": op.WithLoginFlow(op.LoginFlow{
			Primary: op.ExternalStep{Authenticator: overlongContinue{}, KindLabel: "myorg.overlong.continue"},
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logged := &lockedBuffer{}
			tk := testkit.NewProvider(t, testkit.WithOptions(opt, op.WithLogger(slog.New(slog.NewJSONHandler(logged, nil)))))
			const callback = "https://rp.testkit.invalid/callback"
			tk.RegisterClient(t, testkit.ClientFixture{ID: "rp-overlong", PublicClient: true, RedirectURIs: []string{callback}, Scopes: []string{"openid"}})
			browser := newBCLBrowser(t, tk)
			params := scenariokit.AuthorizeParams{ClientID: "rp-overlong", RedirectURI: callback, Scope: "openid", PKCE: scenariokit.NewPKCEPair("")}
			start := mustPairwiseGET(t, browser, tk.Server.URL+"/oidc/auth?"+params.Values().Encode())
			defer start.Body.Close()
			resp := scenariokit.CompleteInteraction(t, browser, tk.Server.URL+start.Header.Get("Location"), tk.Issuer, scenariokit.DefaultSubject)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", resp.StatusCode)
			}
			if !strings.Contains(logged.String(), name) {
				t.Errorf("no log record names the step:\n%s", logged.String())
			}
		})
	}
}

// TestJWTBearer_AcceptsFractionalDates writes the dates as RFC 7519 §2 allows.
func TestJWTBearer_AcceptsFractionalDates(t *testing.T) {
	t.Parallel()
	f := newJBGFixture(t, jbgConfig{})
	at := func(d time.Duration) json.Number {
		return json.Number(strconv.FormatInt(jbgNow.Add(d).Unix(), 10) + ".5")
	}
	for typ, claims := range map[string]map[string]any{
		"JWT": f.plainClaims("alice"), "oauth-id-jag+jwt": f.idjagClaims("alice", jbgBasic),
	} {
		claims["iat"], claims["nbf"], claims["exp"] = at(-time.Second), at(-time.Second), at(time.Minute)
		if resp := f.post(t, jbgReq{assertion: f.sign(t, claims, typ)}); resp.status != http.StatusOK {
			t.Errorf("%s: status = %d, body = %v; want 200", typ, resp.status, resp.body)
		}
	}
}
