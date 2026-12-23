package scenarios_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestStoredScopeAtTheTokenEndpoint keeps a scope name no option accepts
// usable where the client record holds it, whether the request names it or
// leaves scope out.
func TestStoredScopeAtTheTokenEndpoint(t *testing.T) {
	t.Parallel()

	const name = "日本"
	exchange := func(t *testing.T, form url.Values) (int, map[string]any) {
		t.Helper()
		p := newTXProvider(t, txAllowAllPolicy{})
		caller, err := p.tk.Store.GetClient(t.Context(), p.caller.ID)
		if err != nil {
			t.Fatal(err)
		}
		caller.Scopes = []string{name}
		if err := p.tk.Store.UpdateClient(t.Context(), caller); err != nil {
			t.Fatal(err)
		}
		claims := p.defaultSubjectClaims("stored-scope")
		claims.Scope = []string{name}
		form.Set("subject_token", p.mintSubjectToken(t, claims))
		form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
		return p.postTokenExchange(t, form)
	}
	credentials := func(t *testing.T, form url.Values) (int, map[string]any) {
		t.Helper()
		hash, err := op.HashClientSecret(cgClientSecret)
		if err != nil {
			t.Fatal(err)
		}
		p := testkit.NewProvider(t, testkit.WithOptions(scenariokit.WithClientCredentials()))
		p.RegisterClient(t, testkit.ClientFixture{
			ID: "cc-rp", SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic",
			GrantTypes: []string{"client_credentials"}, Scopes: []string{name},
		})
		form.Set("grant_type", "client_credentials")
		return postCustomGrant(t, p, form, "cc-rp", cgClientSecret)
	}
	for grant, post := range map[string]func(*testing.T, url.Values) (int, map[string]any){
		"token exchange": exchange, "client credentials": credentials,
	} {
		for label, form := range map[string]url.Values{"scope left out": {}, "scope named": {"scope": {name}}} {
			t.Run(grant+"/"+label, func(t *testing.T) {
				t.Parallel()
				if status, body := post(t, form); status != http.StatusOK || body["scope"] != name {
					t.Errorf("answer = %d %v, want 200 with scope %q", status, body, name)
				}
			})
		}
	}
}

// TestStoredScopeWithSpaceIsNeverAnswered pins that a stored entry holding a
// space, which the client would read as several scopes, is left out when the
// request leaves scope out.
func TestStoredScopeWithSpaceIsNeverAnswered(t *testing.T) {
	t.Parallel()

	held := []string{"read", "a b"}
	for grant, post := range map[string]func(*testing.T) (int, map[string]any){
		"client credentials": func(t *testing.T) (int, map[string]any) {
			hash, err := op.HashClientSecret(cgClientSecret)
			if err != nil {
				t.Fatal(err)
			}
			p := testkit.NewProvider(t, testkit.WithOptions(scenariokit.WithClientCredentials()))
			p.RegisterClient(t, testkit.ClientFixture{
				ID: "cc-rp", SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic",
				GrantTypes: []string{"client_credentials"}, Scopes: held,
			})
			return postCustomGrant(t, p, url.Values{"grant_type": {"client_credentials"}}, "cc-rp", cgClientSecret)
		},
		"jwt-bearer": func(t *testing.T) (int, map[string]any) {
			f := newJBGFixture(t, jbgConfig{})
			client, err := f.tk.Store.GetClient(t.Context(), jbgBasic)
			if err != nil {
				t.Fatal(err)
			}
			client.Scopes = held
			if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			form := url.Values{"grant_type": {jbgGrantType}, "assertion": {f.sign(t, f.plainClaims("alice"), "")}}
			return postCustomGrant(t, f.tk, form, jbgBasic, jbgSecret)
		},
		"device code": func(t *testing.T) (int, map[string]any) {
			p := newDevProvider(t, held)
			code := p.issueDeviceCode(t, "")
			p.approveDeviceCode(t, code, "u1")
			return p.tokenForm(t, url.Values{"grant_type": {devURNDeviceCode}, "device_code": {code}})
		},
	} {
		t.Run(grant, func(t *testing.T) {
			t.Parallel()
			if status, body := post(t); status != http.StatusOK || body["scope"] != "read" {
				t.Errorf("answer = %d %v, want 200 with scope %q", status, body, "read")
			}
		})
	}
}

// TestPolledRecordStoredWithSpaceInScope redeems a device code and a CIBA
// request written when such an entry was still granted.
func TestPolledRecordStoredWithSpaceInScope(t *testing.T) {
	t.Parallel()

	const want = "openid read"
	held := []string{"openid", "read", "a b"}
	t.Run("device code", func(t *testing.T) {
		t.Parallel()
		p := newDevProvider(t, held)
		code := p.issueDeviceCode(t, want)
		p.approveDeviceCode(t, code, "u1")
		rec, err := p.tk.Store.DeviceCodes().FindByDeviceCode(t.Context(), code)
		if err != nil {
			t.Fatal(err)
		}
		stored := *rec
		stored.ID, stored.UserCode, stored.Scope = "stored-device-code", "STOREDCODE", held
		if err := p.tk.Store.DeviceCodes().Save(t.Context(), &stored); err != nil {
			t.Fatal(err)
		}
		status, body := p.tokenForm(t, url.Values{"grant_type": {devURNDeviceCode}, "device_code": {stored.ID}})
		if status != http.StatusOK || body["scope"] != want {
			t.Errorf("answer = %d %v, want 200 with scope %q", status, body, want)
		}
	})
	t.Run("CIBA request", func(t *testing.T) {
		t.Parallel()
		p := newCIBAProvider(t, held)
		scenariokit.SeedSubject(t, p.tk, cibaDefaultSubject)
		_, asked, _ := p.bcAuthorizeForm(t, url.Values{"scope": {want}, "login_hint": {cibaDefaultSubject}})
		id, _ := asked["auth_req_id"].(string)
		requests := p.tk.Store.CIBARequests()
		if err := requests.Approve(t.Context(), id, cibaDefaultSubject, "", time.Now()); err != nil {
			t.Fatal(err)
		}
		rec, err := requests.FindByAuthReqID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		stored := *rec
		stored.ID, stored.Scope = "stored-auth-req-id", held
		if err := requests.Save(t.Context(), &stored); err != nil {
			t.Fatal(err)
		}
		form := url.Values{"grant_type": {cibaURNGrant}, "auth_req_id": {stored.ID}}
		status, body := postCustomGrant(t, p.tk, form, p.client.ID, cibaClientSecret)
		if status != http.StatusOK || body["scope"] != want {
			t.Errorf("answer = %d %v, want 200 with scope %q", status, body, want)
		}
	})
}
