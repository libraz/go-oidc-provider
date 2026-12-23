package scenarios_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_DCR_VAL_19_ScopeSeparator registers scopes joined by a tab,
// which is no separator in RFC 6749 §3.3.
//
// Spec: RFC 7591 §2 / RFC 6749 §3.3.
func TestScenario_DCR_VAL_19_ScopeSeparator(t *testing.T) {
	t.Parallel()

	p := testkit.NewProvider(t, testkit.WithOptions(op.WithDynamicRegistration(op.DynamicRegistration{Open: true})))
	for scope, want := range map[string]int{
		"openid profile":  http.StatusCreated,
		"openid\tprofile": http.StatusBadRequest,
		"openid\nprofile": http.StatusBadRequest,
	} {
		raw, err := json.Marshal(map[string]any{"redirect_uris": []string{"https://rp.test.invalid/cb"}, "scope": scope})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.Server.URL+"/oidc/register", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got := scenariokit.DecodeJSON(t, resp)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("scope %q: status = %d %v, want %d", scope, resp.StatusCode, got, want)
		}
		if want != http.StatusCreated && got["error"] != "invalid_client_metadata" {
			t.Errorf("scope %q: error = %v, want invalid_client_metadata", scope, got["error"])
		}
	}
}
