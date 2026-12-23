package scenarios_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestMTLSUserinfo_BoundTokenOverARealHandshake issues a certificate-bound
// token and presents it at /userinfo with the certificate coming from the
// TLS handshake of each request, on a server that verifies client chains
// and on one that accepts any client certificate.
func TestMTLSUserinfo_BoundTokenOverARealHandshake(t *testing.T) {
	t.Parallel()

	pki := newMTLSPKI(t, "mtls-userinfo-ca")
	f := newMTLSConfidentialFixture(t)
	topo := mtlsDirect(t, f.tk.OP, pki)
	bound := pki.leafFor(t, "bound")
	other := pki.leafFor(t, "other")

	code, pkce := mtlsRunCodeFlow(t, f.tk, f.client)
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {f.client.RedirectURIs[0]},
		"code_verifier": {pkce.Verifier},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		topo.verifying.URL+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(f.client.ID, f.secret)
	res := topo.send(t, req, topo.verifying, &bound)
	mtlsAssertAuthenticated(t, "token", res, &bound)
	token, _ := res.body["access_token"].(string)

	for serverName, server := range map[string]*httptest.Server{"verifying": topo.verifying, "requesting": topo.requesting} {
		for _, tc := range []struct {
			name string
			cert *tls.Certificate
			want int
		}{
			{"bound certificate", &bound, http.StatusOK},
			{"another certificate", &other, http.StatusUnauthorized},
			{"no certificate", nil, http.StatusUnauthorized},
		} {
			t.Run(serverName+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/oidc/userinfo", http.NoBody)
				if err != nil {
					t.Fatalf("NewRequest: %v", err)
				}
				req.Header.Set("Authorization", "Bearer "+token)
				res := topo.send(t, req, server, tc.cert)
				if res.status != tc.want {
					t.Fatalf("status = %d body = %s, want %d", res.status, res.raw, tc.want)
				}
				if tc.want == http.StatusOK && res.body["sub"] != scenariokit.DefaultSubject {
					t.Errorf("sub = %v, want %q", res.body["sub"], scenariokit.DefaultSubject)
				}
			})
		}
	}
}
