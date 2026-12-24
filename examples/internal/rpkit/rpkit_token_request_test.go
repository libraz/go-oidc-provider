//go:build example

package rpkit_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestCodeFlow_PublicClientSendsNoCredentials pins that a client without a
// secret does not try HTTP Basic first: the OP would refuse that request and
// record a failed client authentication on every login.
func TestCodeFlow_PublicClientSendsNoCredentials(t *testing.T) {
	t.Parallel()

	requests := make(chan *http.Request, 4)
	token := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		requests <- r
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(token.Close)

	h, issuer := newCodeFlowOn(t, func(doc map[string]any) { doc["token_endpoint"] = token.URL })
	callback(t, h, url.Values{"state": {loginState(t, h)}, "code": {"code-from-the-op"}, "iss": {issuer}})

	if n := len(requests); n != 1 {
		t.Errorf("the token endpoint got %d requests, want 1", n)
	}
	if len(requests) == 0 {
		return
	}
	r := <-requests
	if r.Header.Get("Authorization") != "" {
		t.Error("the first request carries an Authorization header")
	}
	if got := r.PostForm.Get("client_id"); got != "demo-rp" {
		t.Errorf("client_id in the body = %q, want demo-rp", got)
	}
}
