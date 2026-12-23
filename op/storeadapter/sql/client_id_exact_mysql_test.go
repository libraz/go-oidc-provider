//go:build testcontainers

package oidcsql_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestMySQL_ClientOfAnotherIDIsNoClient: MySQL compares a client_id by the
// column's collation, so a lookup can return the record of another ID. No
// endpoint of the OP may take the asked ID for that client.
func TestMySQL_ClientOfAnotherIDIsNoClient(t *testing.T) {
	t.Parallel()
	const padded = "rp "
	const callback, managementToken = "https://rp.example.com/callback", "rp-management-token"
	openDB := newMySQLDBFactory(t, false)

	for name, tc := range map[string]struct {
		alter  string
		answer map[string]string // the asked ID to the ID of the record returned, "" for none
	}{
		"shipped schema": {
			answer: map[string]string{"rp": "rp", padded: "rp", "RP": ""},
		},
		"collation changed while the OP runs": {
			alter:  "ALTER TABLE oidc_clients MODIFY id VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NOT NULL",
			answer: map[string]string{"rp": "rp", padded: "rp", "RP": "rp"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := openDB(t)
			s := migratedStore(t, db, oidcsql.MySQL())
			if err := s.RegisterClient(t.Context(), &store.Client{
				ID: "rp", RedirectURIs: []string{callback}, Scopes: []string{"openid"},
				GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
				TokenEndpointAuthMethod: "none", PublicClient: true, Source: store.ClientSourceDynamic,
			}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			hash := sha256.Sum256([]byte(managementToken))
			if err := s.RegistrationAccessTokens().Put(t.Context(), &store.RegistrationAccessToken{
				ClientID: "rp", HashedValue: hex.EncodeToString(hash[:]), CreatedAt: contract.Reference,
			}); err != nil {
				t.Fatalf("RegistrationAccessTokens.Put: %v", err)
			}
			tk := testkit.NewProvider(t, testkit.WithOptions(
				op.WithStore(s), op.WithUserStore(inmem.New().Users()),
				op.WithDynamicRegistration(op.DynamicRegistration{}),
			))
			if tc.alter != "" {
				if _, err := db.ExecContext(t.Context(), tc.alter); err != nil {
					t.Fatalf("change the collation: %v", err)
				}
			}

			for asked, want := range tc.answer {
				client, err := s.Clients().GetClient(t.Context(), asked)
				switch {
				case want == "" && !errors.Is(err, store.ErrNotFound):
					t.Errorf("GetClient(%q) = %+v, %v; want ErrNotFound", asked, client, err)
				case want != "" && (err != nil || client.ID != want):
					t.Errorf("GetClient(%q) = %+v, %v; want the record of %q", asked, client, err, want)
				}
				// The real client gets past the lookup: a login page, a refused code, its record.
				authorize, token, manage := http.StatusBadRequest, "invalid_client", http.StatusUnauthorized
				if asked == "rp" {
					authorize, token, manage = http.StatusFound, "invalid_grant", http.StatusOK
				}
				if got, _ := askOP(t, tk, http.MethodGet, "/oidc/auth?"+url.Values{
					"client_id": {asked}, "redirect_uri": {callback}, "response_type": {"code"}, "scope": {"openid"},
					"state": {"state-0123456789"}, "nonce": {"nonce-0123456789"},
					"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
				}.Encode(), nil, ""); got != authorize {
					t.Errorf("/authorize with client_id %q = %d, want %d", asked, got, authorize)
				}
				if got, body := askOP(t, tk, http.MethodPost, "/oidc/token", url.Values{
					"client_id": {asked}, "redirect_uri": {callback}, "grant_type": {"authorization_code"},
					"code": {"unknown"}, "code_verifier": {strings.Repeat("v", 43)},
				}, ""); !strings.Contains(body, `"`+token+`"`) {
					t.Errorf("/token with client_id %q = %d %s, want %s", asked, got, body, token)
				}
				if got, body := askOP(t, tk, http.MethodGet, "/oidc/register/"+url.PathEscape(asked), nil, managementToken); got != manage {
					t.Errorf("/register/%q = %d %s, want %d", asked, got, body, manage)
				}
			}
		})
	}
}

// askOP sends one request, with form as its body and bearer as its token when
// set, and returns the status and body without following a redirect.
func askOP(t *testing.T, tk *testkit.Provider, method, path string, form url.Values, bearer string) (status int, body string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, tk.Server.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the answer of %s %s: %v", method, path, err)
	}
	return resp.StatusCode, string(raw)
}
