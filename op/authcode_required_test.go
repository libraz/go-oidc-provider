package op_test

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// authorizationCodeOptions returns one explicit instance of each option that
// has no use without the authorization_code grant, keyed by the name the
// error gives it.
func authorizationCodeOptions() map[string]op.Option {
	tmpl := template.Must(template.New("t").Parse("ok"))
	return map[string]op.Option{
		"WithLoginFlow": op.WithLoginFlow(op.LoginFlow{Primary: op.ExternalStep{
			Authenticator: &stubAuth{typeID: op.FactorPassword, aal: op.AAL1, amr: "pwd"},
			KindLabel:     op.StepKind("myorg.password"),
		}}),
		"WithUI":                op.WithUI(op.HTMLUI{Consent: op.PageTemplate{Template: tmpl}}),
		"WithInteractions":      op.WithInteractions(stubInteraction{name: "myorg.kyc.start", trigger: op.TriggerAfterAuthn}),
		"WithFirstPartyClients": op.WithFirstPartyClients("first-party"),
		"WithLogoutUI": op.WithLogoutUI(op.LogoutUI{
			ConfirmTemplate:   template.Must(template.New("c").Parse(logoutUIConfirmSrc)),
			SignedOutTemplate: tmpl,
		}),
		"WithLoginAttemptObserver":      op.WithLoginAttemptObserver(ignoreAttempts{}),
		"WithMFAEncryptionKeys":         op.WithMFAEncryptionKeys(make([]byte, 32)),
		"WithClientIDMetadataDocuments": op.WithClientIDMetadataDocuments(op.ClientIDMetadataDocuments{}),
		"WithFeature(feature.PAR)":      op.WithFeature(feature.PAR),
		"WithFeature(feature.JARM)":     op.WithFeature(feature.JARM),
		"WithPARTTL":                    op.WithPARTTL(time.Minute),
	}
}

// noLoginOpts is a complete configuration for a grant set without a login.
func noLoginOpts(t *testing.T, st store.Store) []op.Option {
	t.Helper()
	return []op.Option{
		op.WithIssuer(validIssuer), op.WithStore(st), withUsersOf(st),
		op.WithKeyset(validKeyset(t)), op.WithCookieKeys(newRandomCookieKey(t)),
	}
}

type ignoreAttempts struct{}

func (ignoreAttempts) Observe(context.Context, op.LoginAttempt) {}

// TestNew_RejectsOptionThatNeedsAuthorizationCode pins that each such option
// set explicitly, combined with a grant set that has no /authorize endpoint,
// fails construction and is named.
func TestNew_RejectsOptionThatNeedsAuthorizationCode(t *testing.T) {
	t.Parallel()

	for _, g := range []grant.Type{grant.ClientCredentials, grant.DeviceCode} {
		options := authorizationCodeOptions()
		if g == grant.DeviceCode {
			options["WithAuthorizationDetailTypes"] = detailTypeOption()
		}
		for name, opt := range options {
			t.Run(g.String()+"/"+name, func(t *testing.T) {
				t.Parallel()
				_, err := op.New(append(noLoginOpts(t, inmem.New()), opt, op.WithGrants(g))...)
				if !errors.Is(err, op.ErrAuthorizationCodeGrantRequired) {
					t.Fatalf("err = %v, want ErrAuthorizationCodeGrantRequired", err)
				}
				if !op.IsServerError(err) {
					t.Errorf("err = %v, want a configuration error", err)
				}
				if !strings.Contains(err.Error(), name) {
					t.Errorf("err = %v, want it to name %s", err, name)
				}
			})
		}
	}
}

func detailTypeOption() op.Option {
	return op.WithAuthorizationDetailTypes(op.AuthorizationDetailType{
		Type:     "payment",
		Validate: func(context.Context, map[string]any, *store.Client) error { return nil },
	})
}

// TestNew_OptionsWithAnotherUseNeedNoAuthorizationCode pins the options that
// serve a grant other than authorization_code.
func TestNew_OptionsWithAnotherUseNeedNoAuthorizationCode(t *testing.T) {
	t.Parallel()

	for name, opts := range map[string][]op.Option{
		"details on client_credentials": {detailTypeOption(), op.WithGrants(grant.ClientCredentials)},
		"details on refresh_token":      {detailTypeOption(), op.WithGrants(grant.RefreshToken)},
		"request objects":               {op.WithFeature(feature.JAR), op.WithGrants(grant.ClientCredentials)},
		"management of registered clients": {
			op.WithDynamicRegistration(op.DynamicRegistration{}),
			op.WithBackchannelLogout(op.BackchannelLogout{}),
			op.WithGrants(grant.ClientCredentials),
		},
		"every option from WithDefaults": {
			op.WithStaticClients(op.PublicClient{ID: "first-party", RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}}),
			op.WithDefaults(slices.Collect(maps.Values(authorizationCodeOptions()))...),
			op.WithGrants(grant.ClientCredentials),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := op.New(append(noLoginOpts(t, inmem.New()), opts...)...); err != nil {
				t.Fatalf("op.New: %v", err)
			}
		})
	}
}

// storeWithoutPAR is a store that never implemented pushed requests.
type storeWithoutPAR struct{ *inmem.Store }

func (storeWithoutPAR) PushedAuthRequests() store.PushedAuthRequestStore { return nil }

// TestNew_ProfileFeaturesNeedAnAuthorizationEndpoint pins that a profile
// which turns PAR and JARM on by itself still serves client_credentials
// alone, without an endpoint or metadata nothing could use.
func TestNew_ProfileFeaturesNeedAnAuthorizationEndpoint(t *testing.T) {
	t.Parallel()

	for name, extra := range map[string][]op.Option{
		"baseline": {op.WithProfile(profile.FAPI2Baseline)},
		"message signing": {
			op.WithProfile(profile.FAPI2MessageSigning), op.WithFeature(feature.MTLS),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := append(noLoginOpts(t, storeWithoutPAR{inmem.New()}), op.WithGrants(grant.ClientCredentials))
			provider, err := op.New(append(opts, extra...)...)
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}

			rec := httptest.NewRecorder()
			provider.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, validIssuer+"/par", nil))
			if rec.Code != http.StatusNotFound {
				t.Errorf("POST /par = %d, want 404", rec.Code)
			}

			rec = httptest.NewRecorder()
			provider.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
				validIssuer+"/.well-known/openid-configuration", nil))
			var doc map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("discovery = %d %s: %v", rec.Code, rec.Body, err)
			}
			for _, member := range []string{
				"pushed_authorization_request_endpoint", "require_pushed_authorization_requests",
				"authorization_signing_alg_values_supported",
				"authorization_encryption_alg_values_supported", "authorization_encryption_enc_values_supported",
			} {
				if v, ok := doc[member]; ok {
					t.Errorf("discovery lists %s = %v", member, v)
				}
			}
			if modes, _ := doc["response_modes_supported"].([]any); slices.ContainsFunc(modes, func(m any) bool {
				return strings.HasSuffix(m.(string), "jwt")
			}) {
				t.Errorf("discovery lists JWT response modes: %v", modes)
			}
		})
	}
}

// TestNew_LoginFlowAsClaimSourceNeedsNoAuthorizationCode pins the
// exemption of the device code and CIBA grants: a login flow that is the claim source is
// legitimate without authorization_code, and an explicit WithUserStore
// takes that role away.
func TestNew_LoginFlowAsClaimSourceNeedsNoAuthorizationCode(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T, explicitUserStore bool, grants ...op.Option) error {
		t.Helper()
		st := inmem.New()
		opts := []op.Option{
			op.WithDefaults(
				op.WithIssuer(validIssuer),
				op.WithStore(st),
				op.WithKeyset(validKeyset(t)),
				op.WithCookieKeys(newRandomCookieKey(t)),
			),
			op.WithLoginFlow(op.LoginFlow{Primary: op.PrimaryPassword{Store: st.UserPasswords()}}),
			op.WithMFAEncryptionKeys(make([]byte, 32)),
		}
		opts = append(opts, grants...)
		if explicitUserStore {
			opts = append(opts, op.WithUserStore(st.Users()))
		}
		_, err := op.New(opts...)
		return err
	}

	t.Run("login flow is claim source", func(t *testing.T) {
		t.Parallel()
		for name, grants := range map[string][]op.Option{
			"device code": {op.WithGrants(grant.DeviceCode)},
			"CIBA":        {op.WithGrants(grant.CIBA), op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubCIBAHintResolver{}})},
		} {
			if err := build(t, false, grants...); err != nil {
				t.Errorf("%s: op.New: %v", name, err)
			}
		}
	})
	t.Run("explicit WithUserStore", func(t *testing.T) {
		t.Parallel()
		err := build(t, true, op.WithGrants(grant.DeviceCode))
		if !errors.Is(err, op.ErrAuthorizationCodeGrantRequired) {
			t.Fatalf("err = %v, want ErrAuthorizationCodeGrantRequired", err)
		}
		for _, name := range []string{"WithLoginFlow", "WithMFAEncryptionKeys"} {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("err = %v, want it to name %s", err, name)
			}
		}
	})
}

// TestNew_EveryOptionWithAuthorizationCodeIsAccepted pins that the check is
// silent once authorization_code is listed, with every option set at once.
func TestNew_EveryOptionWithAuthorizationCodeIsAccepted(t *testing.T) {
	t.Parallel()

	opts := append(noLoginOpts(t, inmem.New()), detailTypeOption(),
		op.WithStaticClients(op.PublicClient{ID: "first-party", RedirectURIs: []string{syncRedirect}, Scopes: []string{"openid"}}),
		op.WithGrants(grant.AuthorizationCode, grant.ClientCredentials))
	opts = slices.AppendSeq(opts, maps.Values(authorizationCodeOptions()))
	if _, err := op.New(opts...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
}

// TestNew_DefaultedLoginFlowWithoutAuthorizationCodeIsAccepted pins that a
// login flow arriving through WithDefaults (the shared harness baseline)
// is not counted.
func TestNew_DefaultedLoginFlowWithoutAuthorizationCodeIsAccepted(t *testing.T) {
	t.Parallel()

	if _, err := op.New(append(validBaseOpts(t), op.WithGrants(grant.ClientCredentials))...); err != nil {
		t.Fatalf("op.New: %v", err)
	}
}
