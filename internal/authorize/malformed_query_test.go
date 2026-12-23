package authorize_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// TestParseRequest_MalformedEncodingRejected pins that both methods refuse
// a parameter list that does not decode. Dropping only the undecodable
// pair would serve the request without it: a lost code_challenge turns
// PKCE off for a confidential client.
func TestParseRequest_MalformedEncodingRejected(t *testing.T) {
	t.Parallel()
	const prefix = "client_id=c1&response_type=code&"
	cases := map[string]string{
		"bad_percent_escape": prefix + "code_challenge=%zz&code_challenge_method=S256",
		"semicolon":          prefix + "code_challenge=abc;code_challenge_method=S256",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			get := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/authorize", http.NoBody)
			get.URL.RawQuery = raw
			post := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/authorize", strings.NewReader(raw))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, r := range []*http.Request{get, post} {
				if req, err := authorize.ParseRequest(r); err == nil {
					t.Errorf("%s: request accepted with code_challenge=%q, want an error", r.Method, req.CodeChallenge)
				}
			}
		})
	}
}
