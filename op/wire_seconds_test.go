package op_test

import (
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
)

// TestNew_RefusesSubSecondWireLifetimes pins that a lifetime or interval
// the OP reports in whole seconds is at least one of them: anything shorter
// is announced as expires_in or interval 0.
func TestNew_RefusesSubSecondWireLifetimes(t *testing.T) {
	t.Parallel()

	ciba := func(edit func(*op.CIBAGrant, time.Duration)) func(time.Duration) op.Option {
		return func(d time.Duration) op.Option {
			g := op.CIBAGrant{HintResolver: stubCIBAHintResolver{}}
			edit(&g, d)
			return op.WithCIBAGrant(g)
		}
	}
	for name, build := range map[string]func(time.Duration) op.Option{
		"WithAccessTokenTTL":           op.WithAccessTokenTTL,
		"WithRefreshTokenTTL":          op.WithRefreshTokenTTL,
		"WithRefreshTokenOfflineTTL":   op.WithRefreshTokenOfflineTTL,
		"WithPARTTL":                   op.WithPARTTL,
		"DeviceCodeGrant.TTL":          func(d time.Duration) op.Option { return op.WithDeviceCodeGrant(op.DeviceCodeGrant{TTL: d}) },
		"DeviceCodeGrant.PollInterval": func(d time.Duration) op.Option { return op.WithDeviceCodeGrant(op.DeviceCodeGrant{PollInterval: d}) },
		"CIBAGrant.DefaultRequestTTL":  ciba(func(g *op.CIBAGrant, d time.Duration) { g.DefaultRequestTTL = d }),
		"CIBAGrant.MaxRequestTTL":      ciba(func(g *op.CIBAGrant, d time.Duration) { g.MaxRequestTTL = d }),
		"CIBAGrant.PollInterval":       ciba(func(g *op.CIBAGrant, d time.Duration) { g.PollInterval = d }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, d := range []time.Duration{-time.Second, time.Nanosecond, time.Second - 1} {
				_, err := op.New(append(validBaseOptsWithInmem(t), op.WithFeature(feature.PAR), build(d))...)
				if err == nil {
					t.Errorf("%s accepted %v", name, d)
				} else if !op.IsServerError(err) || !strings.Contains(err.Error(), name) {
					t.Errorf("%s(%v): err = %v, want a configuration error naming the setting", name, d, err)
				}
			}
			for _, d := range []time.Duration{0, time.Second, 1500 * time.Millisecond} {
				if _, err := op.New(append(validBaseOptsWithInmem(t), op.WithFeature(feature.PAR), build(d))...); err != nil {
					t.Errorf("%s rejected %v: %v", name, d, err)
				}
			}
		})
	}
}
