package userinfo_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/internal/userinfo"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestHandler_SubjectWithoutProjector reads tokens on an OP that projects no
// subject. A token issued while it still did names the user only through its
// grant; one whose grant is not on record names the user itself.
func TestHandler_SubjectWithoutProjector(t *testing.T) {
	t.Parallel()

	const (
		issuer   = "https://op.example"
		clientID = "client-projector"
		rawSub   = "raw-subject-1"
	)
	entry, err := keys.GenerateES256("k1")
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	keySet, err := keys.NewSet([]keys.Entry{entry})
	if err != nil {
		t.Fatalf("keys.NewSet: %v", err)
	}
	clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}

	for _, tc := range []struct {
		name    string
		sub     string
		grantID string
		want    int
	}{
		{name: "issued with a projector", sub: "projected-subject-1", grantID: "grant-1", want: http.StatusOK},
		{name: "issued without a projector", sub: rawSub, grantID: "grant-1", want: http.StatusOK},
		{name: "no grant on record", sub: rawSub, grantID: "grant-gone", want: http.StatusOK},
		{name: "issued with a projector, no grant on record", sub: "projected-subject-1", grantID: "grant-gone", want: http.StatusUnauthorized},
	} {
		for _, format := range []string{"jwt", "opaque"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				t.Parallel()
				s := inmem.New(inmem.WithClock(clock))
				s.PutUser(context.Background(), &store.User{Subject: rawSub, Claims: map[string]any{"email": "alice@example.com"}})
				if err := s.RegisterClient(context.Background(), &store.Client{ID: clientID}); err != nil {
					t.Fatalf("RegisterClient: %v", err)
				}
				if err := s.Grants().Save(context.Background(), &store.Grant{ID: "grant-1", Subject: rawSub, ClientID: clientID}); err != nil {
					t.Fatalf("Grants.Save: %v", err)
				}
				token := "opaque-projector"
				if format == "jwt" {
					signed, err := tokens.SignAccessToken(tokens.SigningKey{KeyID: entry.KeyID, Signer: entry.Signer}, tokens.AccessTokenClaims{
						Issuer: issuer, Subject: tc.sub, Audience: []string{issuer}, ClientID: clientID, GrantID: tc.grantID,
						IssuedAt: clock.now.Unix(), ExpiresAt: clock.now.Add(time.Hour).Unix(), JTI: "at-1", Scope: []string{"openid", "email"},
					})
					if err != nil {
						t.Fatalf("SignAccessToken: %v", err)
					}
					token = signed
				} else if err := s.OpaqueAccessTokens().Save(context.Background(), &store.OpaqueAccessToken{
					ID: token, GrantID: tc.grantID, ClientID: clientID, Subject: rawSub, IssuedSubject: tc.sub,
					Scope: []string{"openid", "email"}, IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Hour),
				}); err != nil {
					t.Fatalf("OpaqueAccessTokens.Save: %v", err)
				}

				req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, issuer+"/userinfo", http.NoBody)
				req.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				userinfo.Handler(userinfo.HandlerDeps{
					Keys: keySet, Issuer: issuer, Clients: s, UserStore: s.Users(), Grants: s.Grants(),
					OpaqueAccessTokens: s.OpaqueAccessTokens(), Clock: clock,
				}).ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
				}
				if tc.want != http.StatusOK {
					return
				}
				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if body["sub"] != tc.sub || body["email"] != "alice@example.com" {
					t.Errorf("body = %v, want sub %q with the user's email", body, tc.sub)
				}
			})
		}
	}
}
