package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// clientCredsClientWithResources registers a confidential client with
// the supplied scopes and RFC 8707 resource allowlist. Mirrors
// [clientCredsClient] but threads the Resources slice through the
// fixture so resource-indicator tests can exercise the allowlist gate.
func clientCredsClientWithResources(
	tb testing.TB,
	prov *testkit.Provider,
	id string,
	scopes, resources []string,
) (*store.Client, string) {
	tb.Helper()
	const secret = "shh-its-a-secret"
	hasher := clientauth.Argon2id{}
	hash, err := hasher.Hash(secret)
	if err != nil {
		tb.Fatalf("Argon2id.Hash: %v", err)
	}
	client := prov.RegisterClient(tb, testkit.ClientFixture{
		ID:                      id,
		SecretHash:              hash,
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  scopes,
		Resources:               resources,
	})
	return client, secret
}

// TestClientCredentials_Resource is a table-driven exercise of the RFC
// 8707 §3 plumbing on the client_credentials grant: the resource form
// parameter MUST be validated against the client's Resources allowlist
// and, on success, MUST surface as the access token's "aud" claim.
// Absent resource MUST fall back to the issuer audience (RFC 9068
// §3 default). The cases are independent enough to run in parallel
// subtests; each registers its own client to avoid cross-test bleed
// through the in-memory store.
func TestClientCredentials_Resource(t *testing.T) {
	t.Parallel()

	const allowed = "https://api.example.com"
	const allowedAlt = "https://other.example.com"
	const disallowed = "https://api.unknown.example"

	cases := []struct {
		name           string
		clientID       string
		clientResource []string
		formResources  []string
		wantStatus     int
		wantError      string
		wantErrorDesc  string
		wantAudience   string
	}{
		{
			name:           "no resource keeps issuer audience",
			clientID:       "client-cc-noresource",
			clientResource: []string{allowed},
			formResources:  nil,
			wantStatus:     http.StatusOK,
		},
		{
			name:           "valueless resource counts as omitted",
			clientID:       "client-cc-valueless",
			clientResource: []string{allowed},
			formResources:  []string{""},
			wantStatus:     http.StatusOK,
		},
		{
			name:           "two spellings of one resource",
			clientID:       "client-cc-spellings",
			clientResource: []string{allowed},
			formResources:  []string{allowed, allowed + "/"},
			wantStatus:     http.StatusOK,
			wantAudience:   allowed,
		},
		{
			name:           "allowed resource binds aud",
			clientID:       "client-cc-allowed",
			clientResource: []string{allowed, allowedAlt},
			formResources:  []string{allowed},
			wantStatus:     http.StatusOK,
			wantAudience:   allowed,
		},
		{
			name:           "valueless repeat is ignored",
			clientID:       "client-cc-valueless-repeat",
			clientResource: []string{allowed},
			formResources:  []string{"", allowed},
			wantStatus:     http.StatusOK,
			wantAudience:   allowed,
		},
		{
			name:           "disallowed resource rejected",
			clientID:       "client-cc-denied",
			clientResource: []string{allowed},
			formResources:  []string{disallowed},
			wantStatus:     http.StatusBadRequest,
			wantError:      "invalid_target",
			wantErrorDesc:  "resource indicator is missing, or unknown",
		},
		{
			name:           "client without registered resources",
			clientID:       "client-cc-no-allowlist",
			clientResource: nil,
			formResources:  []string{allowed},
			wantStatus:     http.StatusBadRequest,
			wantError:      "invalid_target",
			wantErrorDesc:  "resource indicator is missing, or unknown",
		},
		{
			name:           "duplicate identical values tolerated",
			clientID:       "client-cc-dup-same",
			clientResource: []string{allowed},
			formResources:  []string{allowed, allowed},
			wantStatus:     http.StatusOK,
			wantAudience:   allowed,
		},
		{
			name:           "multiple distinct values rejected",
			clientID:       "client-cc-dup-diff",
			clientResource: []string{allowed, allowedAlt},
			formResources:  []string{allowed, allowedAlt},
			wantStatus:     http.StatusBadRequest,
			wantError:      "invalid_target",
			wantErrorDesc:  "only a single resource indicator value is supported",
		},
		{
			name:           "allowed plus disallowed rejected",
			clientID:       "client-cc-mixed",
			clientResource: []string{allowed},
			formResources:  []string{allowed, disallowed},
			wantStatus:     http.StatusBadRequest,
			wantError:      "invalid_target",
			wantErrorDesc:  "only a single resource indicator value is supported",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newClientCredsFixture(t)
			client, secret := clientCredsClientWithResources(
				t, f.prov, tc.clientID,
				[]string{"read"},
				tc.clientResource,
			)

			form := url.Values{}
			form.Set("grant_type", "client_credentials")
			form.Set("scope", "read")
			for _, r := range tc.formResources {
				form.Add("resource", r)
			}

			resp := f.post(t, form, client.ID, secret)
			defer resp.Body.Close()

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d want %d body=%v",
					resp.StatusCode, tc.wantStatus, decodeJSON(t, resp))
			}

			body := decodeJSON(t, resp)
			if tc.wantError != "" {
				if got, _ := body["error"].(string); got != tc.wantError {
					t.Errorf("error=%v want %q", body["error"], tc.wantError)
				}
				if tc.wantErrorDesc != "" {
					if got, _ := body["error_description"].(string); got != tc.wantErrorDesc {
						t.Errorf("error_description=%q want %q", got, tc.wantErrorDesc)
					}
				}
				return
			}

			at, _ := body["access_token"].(string)
			if at == "" {
				t.Fatal("access_token missing on success path")
			}
			if strings.Contains(at, ".") {
				// JWT-format access token: decode and inspect aud.
				verifier := &tokens.AccessTokenVerifier{
					Keys: mustKeySet(t, f.prov), Issuer: f.prov.Issuer, Clock: f.clock,
				}
				parsed, _, err := verifier.Verify(context.Background(), at)
				if err != nil {
					t.Fatalf("AccessTokenVerifier.Verify: %v", err)
				}
				wantAud := tc.wantAudience
				if wantAud == "" {
					// Absent resource: aud falls back to the issuer.
					wantAud = f.prov.Issuer
				}
				if len(parsed.Audience) != 1 || parsed.Audience[0] != wantAud {
					t.Errorf("aud=%v want [%q]", parsed.Audience, wantAud)
				}
			} else {
				t.Fatalf("expected JWT access token, got opaque: %q", at)
			}
		})
	}
}

// TestClientCredentials_Resource_Canonicalisation pins the
// system-wide canonicalisation policy: a request whose resource value
// differs from the registered allowlist entry only by a non-canonical
// shape (mixed-case host, trailing slash, default port) MUST still
// match, and the issued access token's aud claim MUST carry the
// canonical form. Fragment-bearing and userinfo-bearing requests MUST
// be rejected before the allowlist check runs.
func TestClientCredentials_Resource_Canonicalisation(t *testing.T) {
	t.Parallel()

	const registered = "https://api.example.com/orders"

	cases := []struct {
		name       string
		clientID   string
		request    string
		wantStatus int
		wantAud    string
		wantError  string
	}{
		{
			name:       "mixed-case host accepted",
			clientID:   "client-cc-canon-mixedcase",
			request:    "https://API.Example.COM/orders",
			wantStatus: http.StatusOK,
			wantAud:    registered,
		},
		{
			name:       "trailing slash accepted",
			clientID:   "client-cc-canon-trailing",
			request:    "https://api.example.com/orders/",
			wantStatus: http.StatusOK,
			wantAud:    registered,
		},
		{
			name:       "default port stripped",
			clientID:   "client-cc-canon-port",
			request:    "https://api.example.com:443/orders",
			wantStatus: http.StatusOK,
			wantAud:    registered,
		},
		{
			name:       "fragment rejected",
			clientID:   "client-cc-canon-fragment",
			request:    "https://api.example.com/orders#x",
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_target",
		},
		{
			name:       "userinfo rejected",
			clientID:   "client-cc-canon-userinfo",
			request:    "https://user@api.example.com/orders",
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_target",
		},
		{
			name:       "relative URI rejected",
			clientID:   "client-cc-canon-relative",
			request:    "/orders",
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid_target",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newClientCredsFixture(t)
			client, secret := clientCredsClientWithResources(
				t, f.prov, tc.clientID,
				[]string{"read"},
				[]string{registered},
			)

			form := url.Values{}
			form.Set("grant_type", "client_credentials")
			form.Set("scope", "read")
			form.Set("resource", tc.request)

			resp := f.post(t, form, client.ID, secret)
			defer resp.Body.Close()

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d want %d body=%v",
					resp.StatusCode, tc.wantStatus, decodeJSON(t, resp))
			}
			body := decodeJSON(t, resp)
			if tc.wantError != "" {
				if got, _ := body["error"].(string); got != tc.wantError {
					t.Errorf("error=%v want %q", body["error"], tc.wantError)
				}
				return
			}

			at, _ := body["access_token"].(string)
			if at == "" {
				t.Fatal("access_token missing on success path")
			}
			verifier := &tokens.AccessTokenVerifier{
				Keys: mustKeySet(t, f.prov), Issuer: f.prov.Issuer, Clock: f.clock,
			}
			parsed, _, err := verifier.Verify(context.Background(), at)
			if err != nil {
				t.Fatalf("AccessTokenVerifier.Verify: %v", err)
			}
			if len(parsed.Audience) != 1 || parsed.Audience[0] != tc.wantAud {
				t.Errorf("aud=%v want [%q] (canonical form must surface in aud)",
					parsed.Audience, tc.wantAud)
			}
		})
	}
}

// TestClientCredentials_Resource_RegisteredNonCanonical confirms that
// a registered allowlist entry written before the canonicalisation
// policy existed (mixed-case host, trailing slash) still matches a
// canonical request. The Resources field on store.Client is treated
// as the source of truth and re-canonicalised on every lookup so
// historical records continue to work without an explicit migration.
func TestClientCredentials_Resource_RegisteredNonCanonical(t *testing.T) {
	t.Parallel()

	const canonical = "https://api.example.com/orders"
	f := newClientCredsFixture(t)
	client, secret := clientCredsClientWithResources(
		t, f.prov, "client-cc-legacy-registered",
		[]string{"read"},
		[]string{"https://API.Example.COM/orders/"},
	)

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "read")
	form.Set("resource", canonical)

	resp := f.post(t, form, client.ID, secret)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200 body=%v", resp.StatusCode, decodeJSON(t, resp))
	}
}
