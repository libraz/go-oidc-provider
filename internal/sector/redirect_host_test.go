package sector_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/sector"
)

func TestRedirectHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		uris []string
		want string
		err  error
	}{
		{"one", []string{"https://RP.example.com:8443/cb"}, "rp.example.com", nil},
		{"same host twice", []string{"https://rp.example.com/a", "https://rp.example.com:444/b"}, "rp.example.com", nil},
		{"hostless ignored", []string{"com.example.app:/cb", "https://rp.example.com/cb"}, "rp.example.com", nil},
		{"two hosts", []string{"https://a.example.com/cb", "https://b.example.com/cb"}, "", sector.ErrRedirectHostsDiffer},
		{"only hostless", []string{"com.example.app:/cb"}, "", sector.ErrNoRedirectHost},
		{"none", nil, "", sector.ErrNoRedirectHost},
	} {
		got, err := sector.RedirectHost(tc.uris)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: RedirectHost = %q, %v; want %q, %v", tc.name, got, err, tc.want, tc.err)
		}
	}
}

func TestHTTPSRedirectHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		uris []string
		want string
		err  error
	}{
		{"one host", []string{"https://RP.example.com:8443/a", "https://rp.example.com/b"}, "rp.example.com", nil},
		{"two hosts", []string{"https://a.example.com/cb", "https://b.example.com/cb"}, "", sector.ErrRedirectHostsDiffer},
		{"private-use authority", []string{"com.example.app://rp.example.com/cb"}, "", sector.ErrRedirectNotHTTPS},
		{"hostless beside https", []string{"com.example.app:/cb", "https://rp.example.com/cb"}, "", sector.ErrRedirectNotHTTPS},
		{"loopback", []string{"http://127.0.0.1/cb"}, "", sector.ErrRedirectNotHTTPS},
		{"none", nil, "", sector.ErrNoRedirectHost},
	} {
		got, err := sector.HTTPSRedirectHost(tc.uris)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: HTTPSRedirectHost = %q, %v; want %q, %v", tc.name, got, err, tc.want, tc.err)
		}
	}
}
