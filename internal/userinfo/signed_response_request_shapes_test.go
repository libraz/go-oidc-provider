package userinfo_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_RegisteredSigningAlgHoldsForEveryRequestShape sends a signed-only
// and a signed-then-encrypted client's token every way /userinfo takes one,
// with Accept headers that exclude the JWT: the shape stays the registered one,
// and a refused token is answered with the bearer challenge.
func TestHandler_RegisteredSigningAlgHoldsForEveryRequestShape(t *testing.T) {
	t.Parallel()

	f := newUserInfoFixture(t)
	f.putUser(t, "user-1", map[string]any{"email": "alice@example.com"})
	f.putClient(t, &store.Client{ID: "client-signed", UserInfoSignedResponseAlg: "ES256"})
	f.putClient(t, &store.Client{
		ID: "client-encrypted", UserInfoSignedResponseAlg: "ES256",
		UserInfoEncryptedResponseAlg: "RSA-OAEP-256", UserInfoEncryptedResponseEnc: "A256GCM",
		JWKs: newRPEncryptionKeypair(t).jwks,
	})

	requests := map[string]func(token string) *http.Request{
		"GET": func(token string) *http.Request { return f.newGet(t, token) },
		"POST with the header": func(token string) *http.Request {
			req := f.newGet(t, token)
			req.Method = http.MethodPost
			return req
		},
		"POST with the body": func(token string) *http.Request {
			form := strings.NewReader(url.Values{"access_token": {token}}.Encode())
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.newGet(t, token).URL.String(), form)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return req
		},
	}
	for clientID, segments := range map[string]int{"client-signed": 3, "client-encrypted": 5} {
		token := f.signAccessToken(t, func(c *tokens.AccessTokenClaims) { c.ClientID = clientID })
		for how, request := range requests {
			for _, accept := range []string{"", "application/json", "application/jwt;q=0, application/json", "text/html"} {
				send := func(token string) (status int, header http.Header, body string) {
					req := request(token)
					if accept != "" {
						req.Header.Set("Accept", accept)
					}
					resp := f.doRequest(t, req)
					defer resp.Body.Close()
					raw, err := io.ReadAll(resp.Body)
					if err != nil {
						t.Fatalf("read body: %v", err)
					}
					return resp.StatusCode, resp.Header, string(raw)
				}

				status, header, body := send(token)
				got := header.Get("Content-Type")
				if status != http.StatusOK || got != "application/jwt" || strings.Count(body, ".")+1 != segments {
					t.Errorf("%s, %s, Accept %q: %d %s, want a 200 application/jwt of %d segments", clientID, how, accept, status, got, segments)
				}
				status, header, _ = send(token[:strings.LastIndex(token, ".")+1] + "AAAA")
				if challenge := header.Get("WWW-Authenticate"); status != http.StatusUnauthorized || !strings.Contains(challenge, `error="invalid_token"`) {
					t.Errorf("%s, %s, Accept %q, bad signature: %d %q, want a 401 invalid_token challenge", clientID, how, accept, status, challenge)
				}
			}
		}
	}
}
