package endpointsupport_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestInvalidClient_ChallengesARequestThatUsedBasic covers the refusals
// raised after the credentials were read: RFC 6749 §5.2 asks for the
// challenge there as well.
func TestInvalidClient_ChallengesARequestThatUsedBasic(t *testing.T) {
	t.Parallel()
	for _, basic := range []bool{true, false} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", http.NoBody)
		creds := &clientauth.Credentials{ClientID: "rp", Method: clientauth.MethodSecretPost}
		want := ""
		if basic {
			r.SetBasicAuth("rp", "secret")
			creds.Method = clientauth.MethodSecretBasic
			want = endpointsupport.BasicChallenge
		}
		for name, write := range map[string]func(http.ResponseWriter){
			"untrusted certificate": func(w http.ResponseWriter) {
				endpointsupport.WriteClientCertError(w, r, mtls.ErrCertUntrusted, nil, endpointsupport.ServerFault{})
			},
			"public client": func(w http.ResponseWriter) {
				endpointsupport.RequireConfidentialClient(w, &store.Client{ID: "rp", PublicClient: true}, creds, "confidential only", nil)
			},
		} {
			w := httptest.NewRecorder()
			write(w)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s: status = %d, want 401", name, w.Code)
			}
			if got := w.Header().Get("WWW-Authenticate"); got != want {
				t.Errorf("%s, basic %t: WWW-Authenticate = %q, want %q", name, basic, got, want)
			}
		}
	}
}

func TestParseSingleResource_CountsDistinctResources(t *testing.T) {
	t.Parallel()
	client := &store.Client{ID: "rp", Resources: []string{"https://api.example", "https://other.example"}}
	for _, tc := range []struct {
		name   string
		values []string
		ok     bool
	}{
		{"repeated", []string{"https://api.example", "https://api.example"}, true},
		{"two spellings", []string{"https://api.example/", "https://API.example:443"}, true},
		{"two resources", []string{"https://api.example", "https://other.example"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			got, ok := endpointsupport.ParseSingleResource(w, url.Values{"resource": tc.values}, client, "test endpoint")
			if ok != tc.ok {
				t.Fatalf("ok = %t, want %t: %s", ok, tc.ok, w.Body)
			}
			if ok && (len(got) != 1 || got[0] != "https://api.example") {
				t.Errorf("resources = %v, want the one canonical value", got)
			}
		})
	}
}
