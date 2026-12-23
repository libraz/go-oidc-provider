package op_test

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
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

// TestStartupProfile_RecordsExtensionFeatures enables each extension through
// its own option and expects its name, and no other, among the features.
func TestStartupProfile_RecordsExtensionFeatures(t *testing.T) {
	t.Parallel()

	for name, opt := range map[string]op.Option{
		"rar": op.WithAuthorizationDetailTypes(op.AuthorizationDetailType{
			Type:     "payment_initiation",
			Validate: func(context.Context, map[string]any, *store.Client) error { return nil },
		}),
		"grant_management":            op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{op.GrantActionQuery}}),
		"dynamic_registration":        op.WithDynamicRegistration(op.DynamicRegistration{}),
		"shared_signals":              op.WithSharedSignals(),
		"client_id_metadata_document": op.WithClientIDMetadataDocuments(op.ClientIDMetadataDocuments{}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertStrings(t, captureStartupProfile(t, opt), "features", []string{name})
		})
	}
}

// TestStartupProfile_RecordsAccessTokenRevocation pins that the record says
// how, and whether, an issued JWT access token can be revoked. The value
// passes the redacting audit handler, which hides keys naming a token.
func TestStartupProfile_RecordsAccessTokenRevocation(t *testing.T) {
	t.Parallel()

	for want, opts := range map[string][]op.Option{
		"grant_tombstone": nil,
		"jti_registry":    {op.WithAccessTokenRevocationStrategy(op.RevocationStrategyJTIRegistry)},
		"none":            {op.WithAccessTokenRevocationStrategy(op.RevocationStrategyNone)},
	} {
		if got := captureStartupProfile(t, opts...).Extras["access_token_revocation"]; got != want {
			t.Errorf("access_token_revocation = %v, want %q", got, want)
		}
	}
}
