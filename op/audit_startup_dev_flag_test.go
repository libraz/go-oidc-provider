package op_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestStartupProfile_RecordsInsecureBackchannelLogoutForDev pins that
// the dev-only back-channel relaxation is visible on the audit stream,
// not only on the operational logger, and reads false when unset.
func TestStartupProfile_RecordsInsecureBackchannelLogoutForDev(t *testing.T) {
	t.Parallel()

	const key = "insecure_backchannel_logout_for_dev"

	on := captureStartupProfile(t, op.WithIssuer(devIssuer), op.WithAllowInsecureOutboundForDev(op.OutboundBackchannel))
	if got, ok := on.Extras[key]; !ok || got != true {
		t.Fatalf("%s = %v (present=%v) with the option set, want true", key, got, ok)
	}

	off := captureStartupProfile(t)
	if got, ok := off.Extras[key]; !ok || got != false {
		t.Fatalf("%s = %v (present=%v) without the option, want false", key, got, ok)
	}
}

// TestStartupProfile_RecordsExtensionGrants pins that the startup record
// lists the same grants discovery advertises, extension grants included.
func TestStartupProfile_RecordsExtensionGrants(t *testing.T) {
	t.Parallel()

	rec := captureStartupProfile(t, op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: cimdAllowAllExchange{}}))
	grants, _ := rec.Extras["grants"].([]any)
	for _, g := range grants {
		if g == op.TokenExchangeGrantType {
			return
		}
	}
	t.Errorf("grants = %v, want it to include %q", grants, op.TokenExchangeGrantType)
}
