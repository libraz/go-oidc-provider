package op_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestNew_RefusesAdvertisedValueNoRequestCarries pins that an option feeding a
// published list refuses a value a client could read there and never use.
func TestNew_RefusesAdvertisedValueNoRequestCarries(t *testing.T) {
	t.Parallel()

	resource := func(r op.ProtectedResource) op.Option {
		r.Resource = "https://api.example.com"
		return op.WithProtectedResources(r)
	}
	for name, tc := range map[string]struct {
		build    func(value string) op.Option
		at       string
		refused  []string
		accepted []string
	}{
		"claims": {
			func(v string) op.Option { return op.WithClaimsSupported("email", v) },
			"WithClaimsSupported[1]",
			[]string{"", "a\x00b", "a\xffb"},
			[]string{"a b", "役職", "https://example.com/role"},
		},
		"acr": {
			func(v string) op.Option { return op.WithACRValuesSupported(v) },
			"WithACRValuesSupported[0]",
			[]string{" ", "a b", "a\tb", "a\u00a0b", "a\x01b", "a\xffb"},
			[]string{"urn:mace:incommon:iap:silver", "強"},
		},
		"authorization detail type": {
			func(v string) op.Option {
				return op.WithAuthorizationDetailTypes(op.AuthorizationDetailType{
					Type:     v,
					Validate: func(context.Context, map[string]any, *store.Client) error { return nil },
				})
			},
			"WithAuthorizationDetailTypes[0]",
			[]string{"a\x00b", "a\xffb"},
			[]string{"a b", "支払い"},
		},
		"custom grant": {
			func(v string) op.Option { return op.WithCustomGrant(fakeCustomGrant{name: v}) },
			"WithCustomGrant",
			[]string{"a\tb", "a\x00b", "a\xffb"},
			[]string{"urn:example:grant", "a b"},
		},
		"bearer method": {
			func(v string) op.Option {
				return resource(op.ProtectedResource{BearerMethodsSupported: []string{"header", v}})
			},
			"WithProtectedResources[0].BearerMethodsSupported[1]",
			[]string{"", "Header", "cookie"},
			[]string{"body", "query"},
		},
		"resource signing alg": {
			func(v string) op.Option {
				return resource(op.ProtectedResource{ResourceSigningAlgValuesSupported: []string{"ES256", v}})
			},
			"WithProtectedResources[0].ResourceSigningAlgValuesSupported[1]",
			[]string{"", "none"},
			[]string{"PS256"},
		},
	} {
		for _, value := range tc.refused {
			t.Run(name+"/refused "+strconv.Quote(value), func(t *testing.T) {
				t.Parallel()
				_, err := op.New(append(validBaseOptsWithInmem(t), op.WithACRPolicy(stubACRPolicy{}), tc.build(value))...)
				assertConfigurationError(t, err, tc.at, strconv.Quote(value))
			})
		}
		for _, value := range tc.accepted {
			t.Run(name+"/accepted "+value, func(t *testing.T) {
				t.Parallel()
				if _, err := op.New(append(validBaseOptsWithInmem(t), op.WithACRPolicy(stubACRPolicy{}), tc.build(value))...); err != nil {
					t.Fatalf("op.New: %v", err)
				}
			})
		}
	}
}

// TestWithACRPolicy_DeclaresAdvertisedValuesWithoutAuthorizationCode pins why
// the option stays accepted on an OP that serves no /authorize: a CIBA client
// sends acr_values too, and only the policy lets a value of the deployment's
// own be advertised.
func TestWithACRPolicy_DeclaresAdvertisedValuesWithoutAuthorizationCode(t *testing.T) {
	t.Parallel()

	const value = "urn:example:mfa"
	build := func(extra ...op.Option) error {
		opts := append(noLoginOpts(t, inmem.New()), op.WithGrants(grant.CIBA),
			op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubCIBAHintResolver{}}), op.WithACRValuesSupported(value))
		_, err := op.New(append(opts, extra...)...)
		return err
	}
	assertConfigurationError(t, build(), "WithACRValuesSupported", value)
	if err := build(op.WithACRPolicy(op.ACRLevels{value: op.AAL2})); err != nil {
		t.Errorf("declared by the policy, yet refused: %v", err)
	}
}
