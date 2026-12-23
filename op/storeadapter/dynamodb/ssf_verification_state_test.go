//go:build testcontainers

package oidcdynamo_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	oidcdynamo "github.com/libraz/go-oidc-provider/op/storeadapter/dynamodb"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// ssfMaxBody is the largest request body the shared signals endpoints read.
const ssfMaxBody = 64 << 10

// TestDynamoDB_SSFVerificationState pins that the largest state a receiver can
// send fits the item of a poll event, whatever its characters grow to when they
// are stored. The ssf_ready index projects the item, so it counts twice against
// DynamoDB's 400 KB.
func TestDynamoDB_SSFVerificationState(t *testing.T) {
	t.Parallel()

	s, err := oidcdynamo.New(newEmulatorClient(t), oidcdynamo.WithTablePrefix("ssf_state_"))
	if err != nil {
		t.Fatalf("oidcdynamo.New: %v", err)
	}
	if err := s.CreateTables(t.Context()); err != nil {
		t.Fatalf("CreateTables: %v", err)
	}
	const secret = "ssf-state-secret"
	hash, err := op.HashClientSecret(secret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	if err := s.RegisterClient(t.Context(), &store.Client{
		ID: "receiver", SecretHash: hash, Source: store.ClientSourceStatic,
		RedirectURIs: []string{"https://rp.example.com/cb"}, Scopes: []string{"openid", "ssf.manage"},
		GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_basic",
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	p := testkit.NewProvider(t, testkit.WithOptions(op.WithStore(s), op.WithSharedSignals(),
		op.WithGrants(grant.AuthorizationCode, grant.RefreshToken, grant.ClientCredentials)))

	post := func(t *testing.T, path, contentType, body string, authorize func(*http.Request)) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.Server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", contentType)
		authorize(req)
		resp, err := p.HTTPClient(nil).Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return resp.StatusCode, raw
	}
	// A subtest takes its own token: one from here can expire while it waits.
	bearer := func(t *testing.T) func(*http.Request) {
		t.Helper()
		var token struct {
			AccessToken string `json:"access_token"`
		}
		code, raw := post(t, "/oidc/token", "application/x-www-form-urlencoded", "grant_type=client_credentials&scope=ssf.manage",
			func(r *http.Request) { r.SetBasicAuth("receiver", secret) })
		if err := json.Unmarshal(raw, &token); err != nil || token.AccessToken == "" {
			t.Fatalf("/token = %d %s", code, raw)
		}
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token.AccessToken) }
	}
	var stream struct {
		ID string `json:"stream_id"`
	}
	code, raw := post(t, "/oidc/ssf/streams", "application/json",
		`{"events_requested":["https://schemas.openid.net/secevent/caep/event-type/credential-change"]}`, bearer(t))
	if err := json.Unmarshal(raw, &stream); err != nil || stream.ID == "" {
		t.Fatalf("/ssf/streams = %d %s", code, raw)
	}

	for _, tc := range []struct {
		name, unit string
		want       int
	}{
		{"ascii", "a", http.StatusNoContent},
		{"angle bracket", "<", http.StatusNoContent},
		{"line separator", "\u2028", http.StatusNoContent},
		{"kanji", "認", http.StatusNoContent},
		{"emoji", "😀", http.StatusNoContent},
		{"escaped quote", `\"`, http.StatusNoContent},
		{"escaped tab", `\t`, http.StatusNoContent},
		{"escaped control", `\u0001`, http.StatusNoContent},
		{"lone surrogate", `\ud800`, http.StatusBadRequest},
		{"invalid UTF-8", "\xff", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			head, tail := `{"stream_id":"`+stream.ID+`","state":"`, `"}`
			body := head + strings.Repeat(tc.unit, (ssfMaxBody-len(head)-len(tail))/len(tc.unit)) + tail
			if code, raw := post(t, "/oidc/ssf/verify", "application/json", body, bearer(t)); code != tc.want {
				t.Errorf("/ssf/verify with a body of %d bytes = %d %s, want %d", len(body), code, raw, tc.want)
			}
		})
	}
}
