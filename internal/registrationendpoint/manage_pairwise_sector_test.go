package registrationendpoint_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestManage_Update_StoredPairwiseSector updates pairwise clients stored
// before a redirect URI had to be https to carry the sector. An update that
// leaves the sector's basis alone goes through; one that touches it has to
// satisfy the rule a new registration does.
func TestManage_Update_StoredPairwiseSector(t *testing.T) {
	t.Parallel()

	const (
		native  = "com.example.app:/cb"
		web     = "https://rp.example.com/cb"
		sector  = "sector_identifier_uri"
		keySet  = `{"keys":[{"kty":"EC","crv":"P-256","kid":"new","use":"sig","alg":"ES256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`
		renamed = "renamed"
	)
	loopback := []string{"http://127.0.0.1/cb"}
	authority := []string{"com.example.app://callback/cb"}
	for name, tc := range map[string]struct {
		stored, uris []string
		want         int
	}{
		"loopback as stored":              {loopback, loopback, http.StatusOK},
		"private-use authority as stored": {authority, authority, http.StatusOK},
		"two URIs as stored":              {[]string{native, web}, []string{native, web}, http.StatusOK},
		"two URIs in another order":       {[]string{native, web}, []string{web, native}, http.StatusOK},
		"one URI changed": {
			[]string{native, web}, []string{native, "https://rp.example.com/other"}, http.StatusBadRequest,
		},
		"one URI added": {
			loopback, []string{loopback[0], "http://127.0.0.1/other"}, http.StatusBadRequest,
		},
		"URI removed so that the rule holds": {[]string{native, web}, []string{web}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newFixture(t, op.DynamicRegistration{}, op.WithPairwiseSubject([]byte("0123456789abcdef0123456789abcdef")))
			created := f.register(t, map[string]any{
				"redirect_uris": []string{web}, "subject_type": "pairwise", "application_type": "native",
				"token_endpoint_auth_method": "none",
			})
			client, err := f.prov.Store.GetClient(ctx, created.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			client.RedirectURIs = tc.stored
			if err := f.prov.Store.UpdateClient(ctx, client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}

			resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, map[string]any{
				"redirect_uris": tc.uris, "subject_type": "pairwise", "application_type": "native",
				"token_endpoint_auth_method": "none", "client_name": renamed, "jwks": json.RawMessage(keySet),
			})
			defer resp.Body.Close()
			body := decodeBody(t, resp)
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want %d body=%v", resp.StatusCode, tc.want, body)
			}
			if tc.want == http.StatusOK {
				if body["client_name"] != renamed || body["jwks"] == nil {
					t.Errorf("update not applied: %v", body)
				}
				return
			}
			if desc, _ := body["error_description"].(string); !strings.Contains(desc, sector) {
				t.Errorf("error_description=%q does not name %s", desc, sector)
			}
		})
	}
}
