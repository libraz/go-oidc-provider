package op_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestNew_RefusesAStaticClientURIOfTheWrongShape holds a static client to the
// fragment and port rules of dynamic registration.
func TestNew_RefusesAStaticClientURIOfTheWrongShape(t *testing.T) {
	t.Parallel()

	build := func(redirect, postLogout string) error {
		clock := dcrFixedClock()
		_, err := op.New(append(dcrBaseOpts(t, inmem.New(inmem.WithClock(clock)), clock), op.WithStaticClients(op.PublicClient{
			ID: "rp", RedirectURIs: []string{redirect}, PostLogoutRedirectURIs: []string{postLogout},
		}))...)
		return err
	}
	const good = "https://rp.example.com/cb"
	if err := build(good, good); err != nil {
		t.Fatalf("op.New with well-formed URIs: %v", err)
	}
	for bad, rule := range map[string]string{
		"https://rp.example.com/cb#":      "fragment",
		"https://rp.example.com/cb#f":     "fragment",
		"https://rp.example.com:0/cb":     "port",
		"https://rp.example.com:65536/cb": "port",
	} {
		for member, err := range map[string]error{
			"redirect_uri": build(bad, good), "post_logout_redirect_uris": build(good, bad),
		} {
			var opErr *op.Error
			if !errors.As(err, &opErr) || !strings.Contains(err.Error(), member) || !strings.Contains(err.Error(), rule) {
				t.Errorf("%s %s: err = %v, want a configuration error naming the member and the %s", member, bad, err, rule)
			}
		}
	}
}
