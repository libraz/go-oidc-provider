package op_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// TestNew_RefusesOptionOfAnAbsentGrantOrFeature pins that an explicit option
// is refused when nothing the OP has enabled reads it, and that the same option
// inside WithDefaults is not.
func TestNew_RefusesOptionOfAnAbsentGrantOrFeature(t *testing.T) {
	t.Parallel()

	codeOnly := op.WithGrants(grant.AuthorizationCode)
	withRefresh := op.WithGrants(grant.AuthorizationCode, grant.RefreshToken)
	for name, tc := range map[string]struct {
		opt           op.Option
		without, with op.Option
	}{
		"WithRefreshTokenTTL":        {op.WithRefreshTokenTTL(time.Hour), codeOnly, withRefresh},
		"WithRefreshTokenOfflineTTL": {op.WithRefreshTokenOfflineTTL(time.Hour), codeOnly, withRefresh},
		"WithRefreshGracePeriod":     {op.WithRefreshGracePeriod(time.Second), codeOnly, withRefresh},
		"WithStrictOfflineAccess":    {op.WithStrictOfflineAccess(), codeOnly, withRefresh},
		"WithPARTTL":                 {op.WithPARTTL(time.Minute), codeOnly, op.WithFeature(feature.PAR)},
		"WithIDTokenScopeClaims":     {op.WithIDTokenScopeClaims("email"), op.WithGrants(grant.ClientCredentials), codeOnly},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOptsWithInmem(t), tc.opt, tc.without)...)
			assertConfigurationError(t, err, name)
			if _, err := op.New(append(validBaseOptsWithInmem(t), tc.opt, tc.with)...); err != nil {
				t.Errorf("beside what it configures: %v", err)
			}
			if _, err := op.New(append(validBaseOptsWithInmem(t), op.WithDefaults(tc.opt), tc.without)...); err != nil {
				t.Errorf("inside WithDefaults: %v", err)
			}
		})
	}
	if _, err := op.New(append(validBaseOptsWithInmem(t), op.WithPARTTL(time.Minute), op.WithProfile(profile.FAPI2Baseline))...); err != nil {
		t.Errorf("WithPARTTL beside a profile that enables PAR: %v", err)
	}
}
