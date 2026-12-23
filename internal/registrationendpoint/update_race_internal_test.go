//nolint:testpackage // drives the handler with Deps built by hand.
package registrationendpoint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

// TestUpdate_OneTokenAppliesOneUpdate holds several updates until each has
// authenticated with the same registration access token. One applies, and
// the token it returned is the one that stays valid.
func TestUpdate_OneTokenAppliesOneUpdate(t *testing.T) {
	t.Parallel()

	const updates = 4
	_, st := newHangupStore(t)
	var authenticated sync.WaitGroup
	authenticated.Add(updates)
	h := Handler(Deps{
		Issuer: hangupIssuer, RegisterPath: "/register",
		Clients: st, RegistrationAccessTokens: st.RegistrationAccessTokens(),
		ValidateMetadata: func(context.Context, ClientMetadata) error {
			authenticated.Done()
			authenticated.Wait()
			return nil
		},
	})

	answers := make([]*httptest.ResponseRecorder, updates)
	var done sync.WaitGroup
	for i := range answers {
		answers[i] = httptest.NewRecorder()
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, hangupIssuer+"/register/"+hangupClientID,
			strings.NewReader(fmt.Sprintf(`{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none","client_name":"update-%d"}`, i)))
		r.Header.Set("Authorization", "Bearer "+hangupRAT)
		r.Header.Set("Content-Type", "application/json")
		done.Go(func() { h.ServeHTTP(answers[i], r) })
	}
	done.Wait()

	client, err := st.GetClient(context.Background(), hangupClientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	rat, err := st.RegistrationAccessTokens().GetByClientID(context.Background(), hangupClientID)
	if err != nil {
		t.Fatalf("GetByClientID: %v", err)
	}
	applied := 0
	for _, w := range answers {
		if w.Code != http.StatusOK {
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_token") {
				t.Errorf("refused update = %d %s, want 401 invalid_token", w.Code, w.Body)
			}
			continue
		}
		applied++
		var body struct {
			Token string `json:"registration_access_token"`
			Name  string `json:"client_name"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if patterns.Digest(body.Token) != rat.HashedValue {
			t.Errorf("%s: the returned token is not the stored one", body.Name)
		}
		if body.Name != client.ClientName {
			t.Errorf("answered client_name %q, stored %q", body.Name, client.ClientName)
		}
	}
	if applied != 1 {
		t.Errorf("%d updates applied with one token, want 1", applied)
	}
}
