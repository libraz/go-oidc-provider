package tokenendpoint_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// offlineAccessCases: OIDC Core 1.0 §11 has the server ignore
// offline_access unless the response type yields a code, so a grant without
// one answers as if the value had not been sent.
var offlineAccessCases = []struct {
	name       string
	registered []string
	requested  string
	want       string // empty: invalid_scope
}{
	{"omitted scope", []string{"openid", "read", "write", "offline_access"}, "", "read write"},
	{"beside another scope", []string{"read", "write", "offline_access"}, "read offline_access", "read"},
	{"alone behaves as omitted", []string{"openid", "read", "write", "offline_access"}, "offline_access", "read write"},
	{"unregistered", []string{"read", "write"}, "read offline_access", ""},
	{"unregistered alone", []string{"read", "write"}, "offline_access", ""},
}

func TestClientCredentials_OfflineAccessIgnored(t *testing.T) {
	t.Parallel()
	for _, tc := range offlineAccessCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newClientCredsFixture(t)
			client, secret := clientCredsClient(t, f.prov, tc.registered)
			resp := f.post(t, clientCredsForm(tc.requested), client.ID, secret)
			defer resp.Body.Close()
			body := decodeJSON(t, resp)
			if tc.want == "" {
				if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_scope" {
					t.Fatalf("status=%d body=%v, want 400 invalid_scope", resp.StatusCode, body)
				}
				return
			}
			if resp.StatusCode != http.StatusOK || body["scope"] != tc.want {
				t.Fatalf("status=%d scope=%v, want 200 %q", resp.StatusCode, body["scope"], tc.want)
			}
		})
	}
}

// With nothing left to grant, a machine token is still a credential for its
// audience; a delegated token would carry no statement of what was allowed.
func TestNothingLeftToGrant(t *testing.T) {
	t.Parallel()
	registered := []string{"openid", "offline_access"}
	for _, requested := range []string{"", "offline_access"} {
		t.Run("client_credentials requesting "+strconv.Quote(requested), func(t *testing.T) {
			t.Parallel()
			f := newClientCredsFixture(t)
			client, secret := clientCredsClient(t, f.prov, registered)
			resp := f.post(t, clientCredsForm(requested), client.ID, secret)
			defer resp.Body.Close()
			body := decodeJSON(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d body=%v, want 200", resp.StatusCode, body)
			}
			if got, present := body["scope"]; present {
				t.Fatalf("scope=%q, want the member omitted", got)
			}
		})
		t.Run("jwt-bearer requesting "+strconv.Quote(requested), func(t *testing.T) {
			t.Parallel()
			f := newJBFixture(t)
			client, err := f.store.GetClient(context.Background(), jbClient)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			client.Scopes = registered
			updateClient(t, f.store, client)
			var extra []string
			if requested != "" {
				extra = []string{"scope", requested}
			}
			jbExpectError(t, f.post(t, jbClient, jbForm(f.plain(t, "alice"), extra...)), http.StatusBadRequest, "invalid_scope")
			f.expectRejectedReason(t, "scope")
		})
	}
}

func TestJWTBearer_OfflineAccessIgnored(t *testing.T) {
	t.Parallel()
	for _, tc := range offlineAccessCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newJBFixture(t)
			client, err := f.store.GetClient(context.Background(), jbClient)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			client.Scopes = tc.registered
			updateClient(t, f.store, client)

			var extra []string
			if tc.requested != "" {
				extra = []string{"scope", tc.requested}
			}
			rec := f.post(t, jbClient, jbForm(f.plain(t, "alice"), extra...))
			if tc.want == "" {
				jbExpectError(t, rec, http.StatusBadRequest, "invalid_scope")
				return
			}
			body, at := f.expectOK(t, rec)
			if body["scope"] != tc.want || strings.Join(at.Scope, " ") != tc.want {
				t.Fatalf("scope: response=%v token=%q, want %q", body["scope"], at.Scope, tc.want)
			}
		})
	}
}

// An ID-JAG scope claim is compared with the request after the drop.
func TestJWTBearer_OfflineAccessIgnored_BeforeClaimedScope(t *testing.T) {
	t.Parallel()
	f := newJBFixture(t)
	client, err := f.store.GetClient(context.Background(), jbClient)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	client.Scopes = append(client.Scopes, "offline_access")
	updateClient(t, f.store, client)
	claims := f.idjagClaims("alice")
	claims["scope"] = "read"

	body, _ := f.expectOK(t, f.post(t, jbClient, jbForm(f.idjag(t, claims), "scope", "read offline_access")))
	if body["scope"] != "read" {
		t.Fatalf("scope = %v, want read", body["scope"])
	}
}

func updateClient(t *testing.T, s store.ClientRegistry, c *store.Client) {
	t.Helper()
	if err := s.UpdateClient(context.Background(), c); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
}
