package tokenendpoint_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestToken_ValuelessParameterCountsAsOmitted pins RFC 6749 §3.2 for a
// grant that reads the form itself: a parameter without a value neither
// reaches the handler nor trips its parameter policy, while a repeated
// one is still refused when only some occurrences carry a value.
func TestToken_ValuelessParameterCountsAsOmitted(t *testing.T) {
	t.Parallel()

	const grantURN = "urn:example:grant-type:valueless"
	handler := &recordingGrant{
		name:     grantURN,
		policy:   op.ParamPolicy{Allowed: []string{"item"}},
		response: op.CustomGrantResponse{AccessToken: "at", Scope: []string{"read"}},
	}
	prov := testkit.NewProvider(t, testkit.WithOptions(op.WithCustomGrant(handler)))
	f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token"}
	client, secret := customGrantClient(t, prov, grantURN, []string{"read"}, nil)

	resp := f.post(t, url.Values{
		"grant_type": {grantURN}, "item": {""}, "unlisted": {""},
	}, client.ID, secret)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%v", resp.StatusCode, decodeJSON(t, resp))
	}
	if values, present := handler.gotReq.Form["item"]; present {
		t.Errorf("handler received item = %q, want it absent", values)
	}

	repeated := f.post(t, url.Values{"grant_type": {grantURN}, "item": {"", "x"}}, client.ID, secret)
	defer repeated.Body.Close()
	if repeated.StatusCode != http.StatusBadRequest {
		t.Errorf("repeated item: status = %d, want 400", repeated.StatusCode)
	}
}
