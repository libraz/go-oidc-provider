package op

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// startupFeatureOptions maps each option that switches a protocol extension
// on to the name startup.profile reports for it.
var startupFeatureOptions = map[string]string{
	"WithAuthorizationDetailTypes":  "rar",
	"WithGrantManagement":           "grant_management",
	"WithDynamicRegistration":       "dynamic_registration",
	"WithSharedSignals":             "shared_signals",
	"WithClientIDMetadataDocuments": "client_id_metadata_document",
}

// startupOtherOptions lists the options that switch no extension on: they
// supply a dependency, tune a value, relax a check, or are reported under
// another key of the record (profiles, features by flag, grants).
const startupOtherOptions = `
	WithACRPolicy
	WithACRValuesSupported
	WithAccessTokenFormat
	WithAccessTokenFormatPerAudience
	WithAccessTokenRevocationStrategy
	WithAccessTokenTTL
	WithAllowInsecureOutboundForDev
	WithAllowLocalhostIssuerForDev
	WithAllowLocalhostRedirectURIs
	WithAllowPrivateNetwork
	WithAuditLogger
	WithAuthnLockoutStore
	WithBackchannelLogout
	WithCIBAGrant
	WithCORSOrigins
	WithClaimsParameterDisabled
	WithClaimsSupported
	WithClock
	WithCookieKeys
	WithCustomGrant
	WithDPoPNonceSource
	WithDefaultLocale
	WithDefaults
	WithDeviceCodeGrant
	WithDiscoveryMetadata
	WithEncryptionKeyset
	WithEndpoints
	WithFeature
	WithFirstPartyClients
	WithGrants
	WithHighEntropyClientSecrets
	WithIDJAGIssuance
	WithIDTokenScopeClaims
	WithInteractions
	WithIssuer
	WithJWKSHTTPTransport
	WithJWKSRotationActive
	WithJWTBearerGrant
	WithKeyset
	WithLocaleBundle
	WithLogger
	WithLoginAttemptObserver
	WithLoginFlow
	WithLogoutUI
	WithMFAEncryptionKeys
	WithMTLSProxy
	WithMTLSRootCAs
	WithMountPrefix
	WithOpenIDScopeOptional
	WithPARTTL
	WithPairwiseSubject
	WithPreferredLocaleStore
	WithProfile
	WithPrometheus
	WithProtectedResources
	WithRefreshGracePeriod
	WithRefreshTokenOfflineTTL
	WithRefreshTokenTTL
	WithScope
	WithSessionDurabilityPosture
	WithSigningAlgorithm
	WithStaticClients
	WithStore
	WithStrictOfflineAccess
	WithSubjectGenerator
	WithSupportedEncryptionAlgs
	WithTokenExchangeGrant
	WithTrustedProxies
	WithTrustedProxyHosts
	WithUI
	WithUserStore
`

// TestStartupProfile_EveryFeatureOptionIsRecorded requires each option to be
// placed in one of the two lists above, and the record to know exactly the
// extensions of the first. A new extension option cannot be left out of
// startup.profile without someone writing down that it is not one.
func TestStartupProfile_EveryFeatureOptionIsRecorded(t *testing.T) {
	t.Parallel()

	other := strings.Fields(startupOtherOptions)
	known := map[string]bool{}
	for _, fn := range optionConstructors(t) {
		name := fn.Name.Name
		known[name] = true
		_, feature := startupFeatureOptions[name]
		if feature == slices.Contains(other, name) {
			t.Errorf("%s must be in exactly one of startupFeatureOptions (and extensionFeatures) or startupOtherOptions", name)
		}
	}
	for _, name := range slices.Concat(other, slices.Collect(maps.Keys(startupFeatureOptions))) {
		if !known[name] {
			t.Errorf("%s is listed but is not an option of this package", name)
		}
	}

	features := extensionFeatures()
	recorded := make([]string, 0, len(features))
	for _, e := range features {
		recorded = append(recorded, e.name)
	}
	slices.Sort(recorded)
	if want := slices.Sorted(maps.Values(startupFeatureOptions)); !slices.Equal(recorded, want) {
		t.Errorf("extensionFeatures = %v, want %v", recorded, want)
	}
}
