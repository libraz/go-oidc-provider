package op_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

type nilRoundTripper struct{}

func (*nilRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}

type grantlessStore struct{ *inmem.Store }

func (grantlessStore) Grants() store.GrantStore { return nil }

// TestNew_RefusesConfigurationThatCannotWork walks configurations whose
// first request could only fail. Each is refused at construction with an
// error naming the option to change.
func TestNew_RefusesConfigurationThatCannotWork(t *testing.T) {
	t.Parallel()

	rows := []struct {
		name string
		opts func(t *testing.T) []op.Option
		want []string
	}{
		{
			name: "confidential client authenticating with none",
			opts: func(t *testing.T) []op.Option {
				return append(validBaseOptsWithInmem(t), op.WithStaticClients(op.ConfidentialClient{
					ID: "rp", AuthMethod: op.AuthNone, RedirectURIs: []string{"https://rp.example.com/cb"},
				}))
			},
			want: []string{"ConfidentialClient", "PublicClient"},
		},
		{
			name: "confidential client authenticating with a key it cannot carry",
			opts: func(t *testing.T) []op.Option {
				return append(validBaseOptsWithInmem(t), op.WithStaticClients(op.ConfidentialClient{
					ID: "rp", AuthMethod: op.AuthPrivateKeyJWT, RedirectURIs: []string{"https://rp.example.com/cb"},
				}))
			},
			want: []string{"private_key_jwt"},
		},
		{
			name: "static client without an id",
			opts: func(t *testing.T) []op.Option {
				return append(validBaseOptsWithInmem(t), op.WithStaticClients(op.PublicClient{
					RedirectURIs: []string{"https://rp.example.com/cb"},
				}))
			},
			want: []string{"WithStaticClients[0]", "client_id must not be empty"},
		},
		{
			name: "typed-nil back-channel transport",
			opts: func(t *testing.T) []op.Option {
				return append(validBaseOptsWithInmem(t), op.WithBackchannelLogout(op.BackchannelLogout{
					Transport: (*nilRoundTripper)(nil),
				}))
			},
			want: []string{"WithBackchannelLogout", "Transport"},
		},
		{
			name: "grant management without a grant store",
			opts: func(t *testing.T) []op.Option {
				return []op.Option{
					op.WithIssuer(validIssuer), op.WithStore(grantlessStore{inmem.New()}), op.WithKeyset(validKeyset(t)),
					op.WithGrants(grant.ClientCredentials),
					op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{op.GrantActionQuery}}),
				}
			},
			want: []string{"Store.Grants()", "WithGrantManagement"},
		},
		{
			name: "protected resource path with an empty segment",
			opts: func(t *testing.T) []op.Option {
				return append(validBaseOptsWithInmem(t),
					op.WithProtectedResources(op.ProtectedResource{Resource: "https://api.example.com/a//b"}))
			},
			want: []string{"WithProtectedResources[0]", "https://api.example.com/a//b"},
		},
		{
			name: "protected resource path with a dot segment",
			opts: func(t *testing.T) []op.Option {
				return append(validBaseOptsWithInmem(t),
					op.WithProtectedResources(op.ProtectedResource{Resource: "https://api.example.com/a/../b"}))
			},
			want: []string{"WithProtectedResources[0]", "https://api.example.com/a/../b"},
		},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(row.opts(t)...)
			if err == nil {
				t.Fatal("op.New accepted a configuration that cannot work")
			}
			if !op.IsServerError(err) {
				t.Errorf("err = %v, want a configuration error", err)
			}
			for _, want := range row.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want it to name %q", err, want)
				}
			}
		})
	}
}

// TestNew_AcceptsProtectedResourceTrailingSlash is the control: a trailing
// slash is trimmed from the metadata path, so it stays reachable.
func TestNew_AcceptsProtectedResourceTrailingSlash(t *testing.T) {
	t.Parallel()

	for _, res := range []string{"https://api.example.com", "https://api.example.com/", "https://api.example.com/v1/"} {
		if _, err := op.New(append(validBaseOptsWithInmem(t),
			op.WithProtectedResources(op.ProtectedResource{Resource: res}))...); err != nil {
			t.Errorf("op.New with resource %q: %v", res, err)
		}
	}
}
