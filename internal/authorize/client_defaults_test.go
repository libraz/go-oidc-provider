package authorize_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
)

// defaultsRequest parses a valid code request with extra parameters and
// validates it for a client whose default acr is "urn:default".
func defaultsRequest(t *testing.T, extra url.Values, supported []string) (*authorize.Request, error) {
	t.Helper()
	v := url.Values{
		"client_id":             {"rp"},
		"response_type":         {"code"},
		"redirect_uri":          {"https://rp.example.com/cb"},
		"scope":                 {"openid"},
		"state":                 {"s"},
		"nonce":                 {"n"},
		"code_challenge":        {strings.Repeat("A", 43)},
		"code_challenge_method": {"S256"},
	}
	for k, vals := range extra {
		v[k] = vals
	}
	req, err := authorize.ParseValues(v)
	if err != nil {
		t.Fatalf("ParseValues: %v", err)
	}
	client := &store.Client{
		ID:               "rp",
		RedirectURIs:     []string{"https://rp.example.com/cb"},
		ResponseTypes:    []string{"code"},
		GrantTypes:       []string{"authorization_code"},
		Scopes:           []string{"openid"},
		DefaultACRValues: []string{"urn:default"},
	}
	return req, req.ValidateEffectiveRequest(client, nil, authorize.Policy{}, supported)
}

// TestDefaultACRValues_OverriddenByRequest pins OIDC Dynamic Client
// Registration §2: acr_values or an individual acr claim request overrides
// the registered default.
func TestDefaultACRValues_OverriddenByRequest(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		extra url.Values
		want  string
	}{
		{"nothing requested", nil, "urn:default"},
		{"acr_values", url.Values{"acr_values": {"urn:asked"}}, "urn:asked"},
		{"acr claim", url.Values{"claims": {`{"id_token":{"acr":{"value":"urn:asked"}}}`}}, ""},
		{"voluntary acr claim", url.Values{"claims": {`{"id_token":{"acr":null}}`}}, ""},
		{"other claim", url.Values{"claims": {`{"id_token":{"email":null}}`}}, "urn:default"},
	} {
		req, err := defaultsRequest(t, tc.extra, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := strings.Join(req.ACRValues, " "); got != tc.want {
			t.Errorf("%s: ACRValues=%q want %q", tc.name, got, tc.want)
		}
	}
}

// TestUnsupportedACRValue_DescriptionCharset pins RFC 6749 §4.1.2.1: a
// request value the error_description charset bars is not echoed.
func TestUnsupportedACRValue_DescriptionCharset(t *testing.T) {
	t.Parallel()

	for value, echoed := range map[string]bool{"urn:x": true, `a"b`: false, `a\b`: false, "\u00e9": false} {
		_, err := defaultsRequest(t, url.Values{"acr_values": {value}}, []string{"urn:ok"})
		if err == nil {
			t.Fatalf("%q accepted", value)
		}
		if got := strings.Contains(err.Error(), value); got != echoed {
			t.Errorf("%q: echoed=%v want %v (%v)", value, got, echoed, err)
		}
	}
}
