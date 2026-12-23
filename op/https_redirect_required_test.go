package op_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const loopbackCallback = "http://127.0.0.1:9090/callback"

// TestNew_FAPI2_RefusesAnHTTPRedirectSeed holds a static client to the
// profile's redirect_uri scheme rule; a profile without the rule keeps
// admitting the same seed.
func TestNew_FAPI2_RefusesAnHTTPRedirectSeed(t *testing.T) {
	t.Parallel()

	const localhost = "http://localhost:9090/callback"
	dev := op.WithAllowLocalhostRedirectURIs()
	for name, tc := range map[string]struct {
		profile         profile.Profile
		applicationType string
		redirect        string
		opts            []op.Option
		refused         bool
	}{
		"web":                     {profile.FAPI2Baseline, "web", loopbackCallback, nil, true},
		"no application type":     {profile.FAPI2Baseline, "", loopbackCallback, nil, true},
		"message signing":         {profile.FAPI2MessageSigning, "", loopbackCallback, []op.Option{op.WithDPoPNonceSource(stubDPoPNonceSource{})}, true},
		"native":                  {profile.FAPI2Baseline, "native", loopbackCallback, nil, false},
		"development option":      {profile.FAPI2Baseline, "", loopbackCallback, []op.Option{dev}, false},
		"localhost, dev option":   {profile.FAPI2Baseline, "", localhost, []op.Option{dev}, false},
		"other host, dev option":  {profile.FAPI2Baseline, "", "http://rp.test.invalid/cb", []op.Option{dev}, true},
		"https":                   {profile.FAPI2Baseline, "", "https://rp.test.invalid/cb", nil, false},
		"a profile without it":    {profile.OAuth21, "", loopbackCallback, nil, false},
		"another without it":      {profile.OIDCCore, "web", loopbackCallback, nil, false},
		"localhost needs its opt": {profile.FAPI2Baseline, "native", localhost, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clock := dcrFixedClock()
			opts := append(dcrBaseOpts(t, inmem.New(inmem.WithClock(clock)), clock),
				op.WithProfile(tc.profile),
				op.WithStaticClients(op.PrivateKeyJWTClient{
					ID: "rp", JWKSURI: "https://rp.test.invalid/jwks.json",
					RedirectURIs: []string{tc.redirect}, ApplicationType: tc.applicationType,
				}))
			_, err := op.New(append(opts, tc.opts...)...)
			var opErr *op.Error
			if tc.refused && (!errors.As(err, &opErr) || !strings.Contains(err.Error(), "invalid_redirect_uri")) {
				t.Errorf("op.New: err=%v, want a configuration error naming invalid_redirect_uri", err)
			}
			if !tc.refused && err != nil {
				t.Errorf("op.New: %v", err)
			}
		})
	}
}

// TestIntegration_DCR_FAPI2_HTTPRedirect walks one client through the
// registration endpoints: an http redirect_uri is refused for a web client at
// creation and when an update introduces it, and an update that sends back
// what the store already holds passes.
func TestIntegration_DCR_FAPI2_HTTPRedirect(t *testing.T) {
	t.Parallel()

	const https = "https://rp.test.invalid/callback"
	clock := dcrFixedClock()
	st := inmem.New(inmem.WithClock(clock))
	provider, err := op.New(append(dcrBaseOpts(t, st, clock),
		op.WithProfile(profile.FAPI2Baseline),
		op.WithDynamicRegistration(op.DynamicRegistration{}),
	)...)
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)
	metadata := func(applicationType, redirect string) map[string]any {
		m := map[string]any{ //nolint:gosec // G101: metadata names, not credentials.
			"redirect_uris": []string{redirect}, "jwks_uri": "https://rp.test.invalid/jwks.json",
			"token_endpoint_auth_method": "private_key_jwt",
		}
		if applicationType != "" {
			m["application_type"] = applicationType
		}
		return m
	}
	register := func(m map[string]any) jsonResponse {
		issued, err := provider.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
		if err != nil {
			t.Fatalf("IssueInitialAccessToken: %v", err)
		}
		return postJSON(t, srv.URL+"/oidc/register", issued.Value, m)
	}
	refused := func(step string, got jsonResponse) {
		t.Helper()
		if got.status != http.StatusBadRequest || got.body["error"] != "invalid_redirect_uri" {
			t.Errorf("%s: status=%d body=%s, want 400 invalid_redirect_uri", step, got.status, got.raw)
		}
	}
	refused("POST web", register(metadata("web", loopbackCallback)))
	refused("POST without application_type", register(metadata("", loopbackCallback)))

	created := register(metadata("native", loopbackCallback))
	if created.status != http.StatusCreated {
		t.Fatalf("POST native: status=%d body=%s, want 201", created.status, created.raw)
	}
	clientID, _ := created.body["client_id"].(string)
	rat, _ := created.body["registration_access_token"].(string)
	put := func(m map[string]any) jsonResponse {
		m["client_id"] = clientID
		got := requestJSON(t, http.MethodPut, srv.URL+"/oidc/register/"+clientID, rat, m)
		if got.status == http.StatusOK {
			rat, _ = got.body["registration_access_token"].(string)
		}
		return got
	}
	refused("PUT native to web", put(metadata("web", loopbackCallback)))
	if got := put(metadata("web", https)); got.status != http.StatusOK {
		t.Fatalf("PUT https: status=%d body=%s, want 200", got.status, got.raw)
	}
	refused("PUT https to http", put(metadata("web", loopbackCallback)))

	client, err := st.GetClient(context.Background(), clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	client.RedirectURIs = []string{loopbackCallback}
	if err := st.UpdateClient(context.Background(), client); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	if got := put(metadata("web", loopbackCallback)); got.status != http.StatusOK {
		t.Errorf("PUT with the stored value: status=%d body=%s, want 200", got.status, got.raw)
	}
	refused("PUT with another http value", put(metadata("web", loopbackCallback+"2")))
}

// TestNew_WarnsWhenLocalhostRedirectsLiftTheFAPIRule expects the option's
// warning to name the extra reach it has under a FAPI profile, and only there.
func TestNew_WarnsWhenLocalhostRedirectsLiftTheFAPIRule(t *testing.T) {
	t.Parallel()

	for p, want := range map[profile.Profile]bool{profile.FAPI2Baseline: true, profile.OAuth21: false} {
		logged, err := newWithInfoLog(t, append(validBaseOpts(t), op.WithProfile(p), op.WithAllowLocalhostRedirectURIs())...)
		if err != nil {
			t.Fatalf("op.New: %v", err)
		}
		if got := strings.Contains(logged, "web clients"); got != want {
			t.Errorf("%s: warning names web clients = %v, want %v; log:\n%s", p, got, want, logged)
		}
	}
}
