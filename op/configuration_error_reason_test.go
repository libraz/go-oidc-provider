package op_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestConfigurationError_StatesItsReasonOnce: an error that wraps the reason a
// value was refused for shows that reason a single time, after the option.
func TestConfigurationError_StatesItsReasonOnce(t *testing.T) {
	t.Parallel()

	start := func(opts ...op.Option) func(*testing.T) error {
		return func(t *testing.T) error {
			_, err := op.New(append(validBaseOptsWithInmem(t), opts...)...)
			return err
		}
	}
	users := inmem.New()
	badKeys := validJWTBearerGrant()
	badKeys.Issuers[0].JWKS = []byte("not JSON")
	for name, tc := range map[string]struct {
		run  func(*testing.T) error
		want string
	}{
		"static client the registration rules refuse": {func(t *testing.T) error {
			clock := dcrFixedClock()
			_, err := op.New(append(dcrBaseOpts(t, inmem.New(inmem.WithClock(clock)), clock),
				op.WithProfile(profile.FAPI2Baseline),
				op.WithStaticClients(op.PrivateKeyJWTClient{
					ID: "rp", JWKSURI: "https://rp.test.invalid/jwks.json", RedirectURIs: []string{loopbackCallback},
				}))...)
			return err
		}, "WithStaticClients[0] (client_id rp): "},
		"static client invalid on its own": {start(op.WithStaticClients(op.ConfidentialClient{
			ID: "rp", AuthMethod: op.AuthClientSecretBasic, RedirectURIs: []string{"https://rp.test.invalid/cb"},
		})), "WithStaticClients[0]: "},
		"login step": {start(op.WithLoginFlow(op.LoginFlow{
			Primary: op.PrimaryPassword{Store: users.UserPasswords()},
			Rules:   []op.Rule{op.RuleAlways(op.StepTOTP{Store: users.TOTPs()})},
		})), "WithLoginFlow: Rules[0].Then: "},
		"issuer keys": {start(op.WithJWTBearerGrant(badKeys)), "WithJWTBearerGrant"},
		"client secret": {func(*testing.T) error {
			_, err := op.HashHighEntropyClientSecret("short")
			return err
		}, "HashHighEntropyClientSecret: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := tc.run(t)
			var refused *op.Error
			if !errors.As(err, &refused) || refused.Cause == nil {
				t.Fatalf("err = %v, want a configuration error with a cause", err)
			}
			if !strings.Contains(err.Error(), tc.want) || strings.Count(err.Error(), refused.Cause.Error()) != 1 {
				t.Errorf("error = %q, want %q and the reason %q once", err, tc.want, refused.Cause)
			}
		})
	}
}
