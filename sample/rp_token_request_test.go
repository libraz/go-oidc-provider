//go:build example

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestCodeExchangeSendsNoCredentials pins that a client without a secret does
// not try HTTP Basic first: the provider would refuse that request and record a
// failed client authentication on every sign-in.
func TestCodeExchangeSendsNoCredentials(t *testing.T) {
	t.Parallel()

	requests := make(chan *http.Request, 4)
	token := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		requests <- r
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(token.Close)

	rp, issuer := newTestRelyingParty(t, func(doc map[string]any) { doc["token_endpoint"] = token.URL })
	runCallback(t, rp, url.Values{
		"state": {startedState(t, rp)}, "code": {"code-from-the-provider"}, "iss": {issuer},
	})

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
	if got := r.PostForm.Get("client_id"); got != "sample-rp" {
		t.Errorf("client_id in the body = %q, want sample-rp", got)
	}
}
