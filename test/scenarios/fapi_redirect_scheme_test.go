package scenarios_test

// Spec: FAPI 2.0 Security Profile §5.3.2.2 item 8 (redirect URI scheme).

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestFAPIRedirectScheme_StoredClientIsJudgedPerRequest writes the client
// straight into the store, past every registration check, and expects /par and
// /authorize to refuse an http redirect_uri the profile does not admit,
// without redirecting to it.
func TestFAPIRedirectScheme_StoredClientIsJudgedPerRequest(t *testing.T) {
	t.Parallel()

	fapi := []op.Option{op.WithProfile(profile.FAPI2Baseline), op.WithFeature(feature.DPoP)}
	fapiDev := slices.Concat(fapi, []op.Option{op.WithAllowLocalhostRedirectURIs()})
	const (
		loopback = "http://127.0.0.1:9090/callback"
		remote   = "http://rp.testkit.invalid/callback"
	)
	for name, tc := range map[string]struct {
		opts            []op.Option
		applicationType string
		redirect        string
		refused         bool
	}{
		"web":                               {fapi, "web", loopback, true},
		"no application type":               {fapi, "", loopback, true},
		"native":                            {fapi, "native", loopback, false},
		"native on another host":            {fapi, "native", remote, true},
		"web with the development option":   {fapiDev, "web", loopback, false},
		"other host, development option":    {fapiDev, "web", remote, true},
		"web over https":                    {fapi, "web", "https://rp.testkit.invalid/callback", false},
		"web without a profile":             {[]op.Option{op.WithFeature(feature.PAR)}, "web", loopback, false},
		"other host without a FAPI profile": {[]op.Option{op.WithProfile(profile.OIDCCore), op.WithFeature(feature.PAR)}, "web", remote, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newPrivateKeyJWTFixture(t, tc.opts...)
			store := func(applicationType, redirect string) {
				ctx := context.Background()
				client, err := f.tk.Store.Clients().GetClient(ctx, f.clientID)
				if err != nil {
					t.Fatalf("GetClient: %v", err)
				}
				client.ApplicationType, client.RedirectURIs = applicationType, []string{redirect}
				if err := f.tk.Store.UpdateClient(ctx, client); err != nil {
					t.Fatalf("UpdateClient: %v", err)
				}
			}
			push := func() (int, map[string]any) {
				form := f.fapiHappyForm()
				form.Set("redirect_uri", tc.redirect)
				resp := f.parPost(t, form)
				defer func() { _ = resp.Body.Close() }()
				return resp.StatusCode, scenariokit.DecodeJSON(t, resp)
			}

			store(tc.applicationType, tc.redirect)
			status, body := push()
			if refused := status == http.StatusBadRequest && body["error"] == "invalid_request"; refused != tc.refused || (!refused && status != http.StatusCreated) {
				t.Fatalf("/par status=%d body=%v, refused want %v", status, body, tc.refused)
			}

			if tc.refused {
				if tc.redirect != loopback {
					return // no client may push it
				}
				// Push while the record is native, then change the record.
				store("native", tc.redirect)
				if status, body = push(); status != http.StatusCreated {
					t.Fatalf("/par for the native record: status=%d body=%v", status, body)
				}
				store(tc.applicationType, tc.redirect)
			}
			requestURI, _ := body["request_uri"].(string)
			query := url.Values{"client_id": {f.clientID}, "request_uri": {requestURI}}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
				f.tk.Server.URL+"/oidc/auth?"+query.Encode(), http.NoBody)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := f.tk.HTTPClient(nil).Do(req)
			if err != nil {
				t.Fatalf("GET /auth: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if refused := resp.StatusCode == http.StatusBadRequest; refused != tc.refused {
				t.Errorf("/auth status=%d, refused want %v", resp.StatusCode, tc.refused)
			}
			if tc.refused {
				if answer := scenariokit.DecodeJSON(t, resp); answer["error"] != "invalid_request" {
					t.Errorf("/auth answer=%v, want invalid_request", answer)
				}
			}
			if location := resp.Header.Get("Location"); tc.refused && location != "" {
				t.Errorf("/auth redirects to %q, want no redirect", location)
			}
		})
	}
}
