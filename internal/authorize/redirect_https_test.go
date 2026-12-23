package authorize_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// TestRequest_Validate_HTTPSRedirectRequired holds a registered redirect_uri
// to https where the policy asks for it. Only a native client keeps loopback
// http, and WebLoopbackRedirect extends that to every client.
func TestRequest_Validate_HTTPSRedirectRequired(t *testing.T) {
	t.Parallel()

	uris := map[string]struct{ http, loopback bool }{
		"https://rp.example.com/cb": {},
		"https://127.0.0.1/cb":      {},
		"com.example.app:/cb":       {},
		"http://127.0.0.1:9090/cb":  {http: true, loopback: true},
		"http://[::1]/cb":           {http: true, loopback: true},
		"http://localhost/cb":       {http: true, loopback: true},
		"HTTP://127.0.0.1/cb":       {http: true, loopback: true},
		"http://rp.example.com/cb":  {http: true},
		"http://127.0.0.1.evil/cb":  {http: true},
		"http://127.0.0.2/cb":       {http: true},
	}
	for uri, kind := range uris {
		for _, applicationType := range []string{"", "web", "native"} {
			for _, required := range []bool{false, true} {
				for _, webLoopback := range []bool{false, true} {
					var want error
					exempt := kind.loopback && (applicationType == "native" || webLoopback)
					if required && kind.http && !exempt {
						want = authorize.ErrRedirectURINotHTTPS
					}
					values := goodValues()
					values.Set("redirect_uri", uri)
					req, err := authorize.ParseValues(values)
					if err != nil {
						t.Fatalf("ParseValues(%q): %v", uri, err)
					}
					client := goodClient()
					client.RedirectURIs = []string{uri}
					client.ApplicationType = applicationType
					err = req.Validate(client, nil, authorize.Policy{
						HTTPSRedirectRequired: required, WebLoopbackRedirect: webLoopback,
					})
					if !errors.Is(err, want) {
						t.Errorf("%q application_type=%q required=%v webLoopback=%v: err=%v want %v",
							uri, applicationType, required, webLoopback, err, want)
					}
					if authorize.RefusesRedirectURI(err) != (want != nil) {
						t.Errorf("%q: RefusesRedirectURI(%v) = %t", uri, err, want == nil)
					}
					if want != nil && authorize.IsRedirectSafe(err) {
						t.Errorf("%q: %v is reported as redirect-safe", uri, err)
					}
				}
			}
		}
	}
}
