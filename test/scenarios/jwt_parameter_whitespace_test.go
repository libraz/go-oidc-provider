package scenarios_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestJWTParameters_AcceptLineBreaks: a client that sends the content of a
// file as client_assertion or request may send its line breaks with it. The
// decoder drops them, so the control character rule for parameters leaves
// these out.
func TestJWTParameters_AcceptLineBreaks(t *testing.T) {
	t.Parallel()
	fold := func(at func(string) int) func(string) string {
		return func(s string) string { return s[:at(s)] + "\n" + s[at(s):] }
	}
	for name, form := range map[string]func(string) string{
		"trailing newline":    func(s string) string { return s + "\n" },
		"trailing CRLF":       func(s string) string { return s + "\r\n" },
		"folded in header":    fold(func(string) int { return 10 }),
		"folded in payload":   fold(func(s string) int { return strings.LastIndex(s, ".") - 10 }),
		"folded in signature": fold(func(s string) int { return len(s) - 20 }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tk := testkit.NewProvider(t)
			kp := newPKJWTKeypair(t, "ws-key")
			registerPKJWTClient(t, tk, "ws-client", kp)
			aud, _ := pkjwtAudiences(tk)
			assertion := signedClientAssertion(t, kp, pkjwtClaims("ws-client", aud, time.Now().UTC()))
			if resp := postPKJWTAssertion(t, tk, form(assertion), nil); resp.Body["error"] != "invalid_grant" {
				t.Errorf("client_assertion: want the client authenticated and the unknown code refused, got status = %d, body = %v", resp.StatusCode, resp.Body)
			}

			f := newJARFixture(t)
			resp := f.authorizeGet(t, url.Values{
				"client_id": {f.clientID}, "request": {form(f.signES256(t, f.happyClaims()))},
			})
			defer func() { _ = resp.Body.Close() }()
			if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || strings.Contains(loc, "error=") {
				t.Errorf("request: status = %d, location = %q", resp.StatusCode, loc)
			}
		})
	}
}
