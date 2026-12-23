package parendpoint_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

// TestPAR_JAR_RejectsOtherClientIDWithoutBodyClientID pins the request
// object's client_id to the authenticated client when the body names none.
func TestPAR_JAR_RejectsOtherClientIDWithoutBodyClientID(t *testing.T) {
	t.Parallel()

	f := newJARFixture(t)
	claims := f.happyClaims()
	claims["client_id"] = "another-client"
	resp := postPARForm(t, f.prov.HTTPClient(nil), f.endpoint,
		url.Values{"request": {f.jarSign(t, claims)}}, f.rp.ID, f.secret)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", resp.StatusCode)
	}
}

// TestPAR_JAR_RejectsRepeatedParameters pins RFC 6749 §3.1 on the pushed body
// when a request object is present and would replace the repeated values.
func TestPAR_JAR_RejectsRepeatedParameters(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"request", "state", "request_uri"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newJARFixture(t)
			signed := f.jarSign(t, f.happyClaims())
			form := url.Values{"request": {signed}}
			switch name {
			case "request":
				form["request"] = []string{signed, "ignored"}
			case "state":
				form["state"] = []string{"a", "b"}
			case "request_uri":
				form["request_uri"] = []string{"", "urn:ietf:params:oauth:request_uri:x"}
			}
			resp := postPARForm(t, f.prov.HTTPClient(nil), f.endpoint, form, f.rp.ID, f.secret)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status=%d want 400", resp.StatusCode)
			}
			if body := decodeJSON(t, resp); body["error"] != "invalid_request" {
				t.Errorf("error=%v want invalid_request", body["error"])
			}
		})
	}
}

// TestAuthorize_PushedRequestQuery pins the query that may redeem a
// request_uri: client_id is required (RFC 9126 §4) and nothing repeats.
func TestAuthorize_PushedRequestQuery(t *testing.T) {
	t.Parallel()

	f := newJARFixture(t)
	resp := postPARForm(t, f.prov.HTTPClient(nil), f.endpoint,
		url.Values{"request": {f.jarSign(t, f.happyClaims())}}, f.rp.ID, f.secret)
	uri, _ := decodeJSON(t, resp)["request_uri"].(string)
	_ = resp.Body.Close()
	if uri == "" {
		t.Fatal("request_uri missing")
	}
	for _, tc := range []struct {
		name  string
		query url.Values
		want  int
	}{
		{"no client_id", url.Values{"request_uri": {uri}}, http.StatusBadRequest},
		{"repeated client_id", url.Values{"client_id": {f.rp.ID, "other"}, "request_uri": {uri}}, http.StatusBadRequest},
		{"repeated request_uri", url.Values{"client_id": {f.rp.ID}, "request_uri": {uri, "x"}}, http.StatusBadRequest},
		{"client_id and request_uri", url.Values{"client_id": {f.rp.ID}, "request_uri": {uri}}, http.StatusFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
				f.prov.Server.URL+"/oidc/auth?"+tc.query.Encode(), http.NoBody)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			got, err := f.prov.HTTPClient(nil).Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer got.Body.Close()
			if got.StatusCode != tc.want {
				t.Errorf("status=%d want %d", got.StatusCode, tc.want)
			}
		})
	}
}
