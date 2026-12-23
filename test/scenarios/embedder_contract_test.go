package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_CIBA_003_ApprovalOfAnUnknownRequest approves a request the
// store does not hold.
//
// Spec: CIBA Core §10.
func TestScenario_CIBA_003_ApprovalOfAnUnknownRequest(t *testing.T) {
	t.Parallel()
	p := newCIBAProvider(t, []string{"openid"})
	err := p.tk.Store.CIBARequests().Approve(t.Context(), "never-issued", cibaDefaultSubject, "", time.Now())
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Approve = %v, want store.ErrNotFound", err)
	}
}

// TestScenario_CIBA_010_ApprovalForAnotherUser approves a request on behalf of
// a user it was not made for.
//
// Spec: CIBA Core §10.
func TestScenario_CIBA_010_ApprovalForAnotherUser(t *testing.T) {
	t.Parallel()
	p := newCIBAProvider(t, []string{"openid"})
	scenariokit.SeedSubject(t, p.tk, cibaDefaultSubject)
	_, asked, _ := p.bcAuthorizeForm(t, url.Values{"scope": {"openid"}, "login_hint": {cibaDefaultSubject}})
	id, _ := asked["auth_req_id"].(string)
	requests := p.tk.Store.CIBARequests()
	if err := requests.Approve(t.Context(), id, "someone-else", "", time.Now()); !errors.Is(err, store.ErrConflict) {
		t.Errorf("Approve = %v, want store.ErrConflict", err)
	}
	form := url.Values{"grant_type": {cibaURNGrant}, "auth_req_id": {id}}
	if status, body := postCustomGrant(t, p.tk, form, p.client.ID, cibaClientSecret); status != http.StatusBadRequest || body["error"] != "authorization_pending" {
		t.Errorf("poll after it: %d %v, want 400 authorization_pending", status, body)
	}
}

// TestScenario_RI_064_ClientCredentialsChecksEveryResource pairs a registered
// resource with a malformed one in both orders.
//
// Spec: RFC 8707 §2.
func TestScenario_RI_064_ClientCredentialsChecksEveryResource(t *testing.T) {
	t.Parallel()
	const api = "https://api.example.com/"
	hash, err := op.HashClientSecret(cgClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(scenariokit.WithClientCredentials()))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: "cc-rp", SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"client_credentials"}, Scopes: []string{"read"}, Resources: []string{api},
	})
	for _, tc := range []struct {
		values []string
		want   int
	}{
		{[]string{api}, http.StatusOK},
		{[]string{api, "not a uri"}, http.StatusBadRequest},
		{[]string{"not a uri", api}, http.StatusBadRequest},
	} {
		status, body := postCustomGrant(t, tk, url.Values{"grant_type": {"client_credentials"}, "resource": tc.values}, "cc-rp", cgClientSecret)
		if status != tc.want || status == http.StatusBadRequest && body["error"] != "invalid_target" {
			t.Errorf("%q: %d %v, want %d", tc.values, status, body, tc.want)
		}
	}
}

// TestScenario_CC_004_NoUserInTheAuditEvent reads the event of a grant that has
// no resource owner.
//
// Spec: RFC 6749 §4.4.
func TestScenario_CC_004_NoUserInTheAuditEvent(t *testing.T) {
	t.Parallel()
	const id = "rp-cc-004"
	tk, sink := ccProvider(t, id, cgClientSecret, []string{"api"})
	if status, body := postCustomGrant(t, tk, url.Values{"grant_type": {"client_credentials"}}, id, cgClientSecret); status != http.StatusOK {
		t.Fatalf("status = %d, body = %v", status, body)
	}
	granted := sink.records("client_credentials.granted")
	if len(granted) != 1 || granted[0]["client_id"] != id {
		t.Fatalf("events = %v, want one that names the client", granted)
	}
	for _, name := range []string{"actor_id", "session_id", "grant_id"} {
		if got := granted[0][name]; got != nil && got != "" {
			t.Errorf("%s = %v, want none", name, got)
		}
	}
	if extras, _ := granted[0]["extras"].(map[string]any); extras["grant_id"] != nil {
		t.Errorf("extras name a grant: %v", extras)
	}
}

// subjectCustomGrant records whether a request comes with a user.
type subjectCustomGrant struct {
	recordingCustomGrant
	seen []op.CustomGrantRequest
}

func (g *subjectCustomGrant) Handle(ctx context.Context, req op.CustomGrantRequest) (op.CustomGrantResponse, error) {
	g.mu.Lock()
	g.seen = append(g.seen, req)
	g.mu.Unlock()
	return g.recordingCustomGrant.Handle(ctx, req)
}

// TestScenario_CG_009_HandlerReceivesTheClientAndNoUser reads the request a
// custom grant handler is given.
//
// Spec: RFC 6749 §4.5.
func TestScenario_CG_009_HandlerReceivesTheClientAndNoUser(t *testing.T) {
	t.Parallel()
	const urn = "urn:example:params:oauth:grant-type:who"
	handler := &subjectCustomGrant{recordingCustomGrant: recordingCustomGrant{
		name: urn, response: op.CustomGrantResponse{AccessToken: "token-from-handler", AccessTokenTTL: time.Minute},
	}}
	tk, rp := newCGProvider(t, handler, []string{"read"}, nil)
	postCustomGrant(t, tk, url.Values{"grant_type": {urn}}, rp.ID, cgClientSecret)
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if len(handler.seen) != 1 || handler.seen[0].Client == nil || handler.seen[0].Client.ID != rp.ID {
		t.Fatalf("the handler was called %d times, or without its client", len(handler.seen))
	}
	if got := handler.seen[0].Subject; got != nil {
		t.Errorf("Subject = %+v, want nil", got)
	}
}

// requireRefreshLifetime redeems a refresh token shortly before ttl ends, and
// another one shortly after it.
func requireRefreshLifetime(t *testing.T, ttl time.Duration, opts ...op.Option) {
	t.Helper()
	for offset, want := range map[time.Duration]int{-time.Second: http.StatusOK, time.Second: http.StatusBadRequest} {
		clock := &movingClock{}
		tk := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(opts...))
		rp, secret := clRegisterRP(t, tk, "rp-ttl")
		pkce := scenariokit.NewPKCEPair("")
		flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID: rp.ID, RedirectURI: rp.RedirectURIs[0], Scope: "openid", PKCE: pkce,
		})
		tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
			Code: flow.Code, RedirectURI: rp.RedirectURIs[0], Verifier: pkce.Verifier, ClientID: rp.ID, ClientSecret: secret,
		})
		clock.offset.Store(int64(ttl + offset))
		got := postRefreshToken(t, tk, tok.RefreshToken, rp.ID, secret)
		if got.StatusCode != want || want != http.StatusOK && got.Raw["error"] != "invalid_grant" {
			t.Errorf("%v after issue: %d %v, want %d", ttl+offset, got.StatusCode, got.Raw, want)
		}
	}
}

// TestScenario_BT_005_DefaultRefreshTokenLifetime uses a provider without the
// option.
//
// Spec: RFC 6749 §10.4.
func TestScenario_BT_005_DefaultRefreshTokenLifetime(t *testing.T) {
	t.Parallel()
	requireRefreshLifetime(t, 30*24*time.Hour)
}

// TestScenario_BT_006_ConfiguredRefreshTokenLifetime sets one minute.
//
// Spec: RFC 6749 §10.4.
func TestScenario_BT_006_ConfiguredRefreshTokenLifetime(t *testing.T) {
	t.Parallel()
	requireRefreshLifetime(t, time.Minute, op.WithRefreshTokenTTL(time.Minute))
}

var errDeviceLookup = errors.New("device code store unavailable")

type unreadableDeviceCodes struct{ store.DeviceCodeStore }

func (unreadableDeviceCodes) FindByUserCode(context.Context, string) (*store.DeviceCode, error) {
	return nil, errDeviceLookup
}

// TestScenario_BT_011_UserCodeLookupFaultIsNotAnUnknownCode looks a user code
// up while the store is down.
//
// Spec: RFC 8628 §3.3.
func TestScenario_BT_011_UserCodeLookupFaultIsNotAnUnknownCode(t *testing.T) {
	t.Parallel()
	p := newDevProvider(t, []string{"openid"})
	_, userCode := p.issueUserCode(t)
	deps := &devicecodekit.Deps{DeviceCodes: unreadableDeviceCodes{p.tk.Store.DeviceCodes()}}
	_, err := devicecodekit.PendingRequest(t.Context(), deps, userCode)
	if !errors.Is(err, errDeviceLookup) || errors.Is(err, devicecodekit.ErrUnknownDeviceCode) {
		t.Errorf("PendingRequest = %v, want the fault of the store", err)
	}
}

// TestScenario_CA_CSJWT_17_PublicClientCannotUseAnAssertion sends a valid
// assertion for a client registered with the method none.
//
// Spec: RFC 6749 §2.3.
func TestScenario_CA_CSJWT_17_PublicClientCannotUseAnAssertion(t *testing.T) {
	t.Parallel()
	f := newPrivateKeyJWTFixture(t)
	redeem := func() (int, string) {
		status, _, body := sendRaw(t, f.tk, http.MethodPost, "/oidc/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {"never-issued"}, "redirect_uri": {f.redirectURI},
			"client_assertion": {f.clientAssertion(t)}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		}, nil)
		return status, body
	}
	if status, body := redeem(); status != http.StatusBadRequest {
		t.Fatalf("the registered client: %d %s, want to pass authentication", status, body)
	}
	client, err := f.tk.Store.GetClient(t.Context(), f.clientID)
	if err != nil {
		t.Fatal(err)
	}
	client.TokenEndpointAuthMethod = "none"
	if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	if status, body := redeem(); status != http.StatusUnauthorized {
		t.Errorf("the public client: %d %s, want 401", status, body)
	}
}

// TestScenario_RP_ERR_04_HookCannotReachOtherClients has the metadata hook
// write into the slices it is given, defaults of the OP among them.
//
// Spec: OP design.
func TestScenario_RP_ERR_04_HookCannotReachOtherClients(t *testing.T) {
	t.Parallel()
	calls := 0
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithDynamicRegistration(op.DynamicRegistration{
		ValidateMetadata: func(_ context.Context, m op.ClientMetadata) error {
			if calls++; calls > 1 {
				return nil
			}
			for _, values := range [][]string{m.RedirectURIs, m.GrantTypes, m.ResponseTypes} {
				for i := range values {
					values[i] = "written-by-the-hook"
				}
			}
			return nil
		},
	})))
	f := &dcrFixture{tk: tk, endpoint: tk.Server.URL + "/oidc/register"}
	first := f.post(t, f.mintIAT(t), "", map[string]any{"redirect_uris": []string{"https://first.test.invalid/cb"}})
	_ = first.Body.Close()
	_, _, _, second := f.register(t, nil)
	for member, want := range map[string]string{
		"redirect_uris": "https://rp.test.invalid/cb", "grant_types": "authorization_code", "response_types": "code",
	} {
		values, _ := second[member].([]any)
		if len(values) == 0 || values[0] != want {
			t.Errorf("%s of the second client = %v, want %s first", member, second[member], want)
		}
	}
	if calls != 2 {
		t.Errorf("the hook ran %d times, want 2", calls)
	}
}
