package op_test

import (
	"crypto/elliptic"
	"crypto/x509"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// optionUse says what becomes of one option on an OP that has the
// client_credentials grant and no feature: refused, or read by readBy.
type optionUse struct {
	opt    op.Option
	readBy string
}

// issuerFor names the issuer an option needs when it is not [validIssuer].
var issuerFor = map[string]string{
	"WithAllowInsecureOutboundForDev": "http://127.0.0.1:8080",
	"WithAllowLocalhostIssuerForDev":  "http://localhost:8080",
}

// optionUses holds one row for each option of the package.
func optionUses(t *testing.T, st *inmem.Store) map[string]optionUse {
	t.Helper()

	bundle, err := op.LocaleBundleFromMap("fr", map[string]string{"k": "v"})
	if err != nil {
		t.Fatal(err)
	}
	refused := func(opt op.Option) optionUse { return optionUse{opt: opt} }
	uses := map[string]optionUse{
		"WithAccessTokenFormat":             {op.WithAccessTokenFormat(store.AccessTokenFormatOpaque), "every access token"},
		"WithAccessTokenFormatPerAudience":  {op.WithAccessTokenFormatPerAudience(map[string]store.AccessTokenFormat{"https://api.example.com": store.AccessTokenFormatOpaque}), "an access token for that resource"},
		"WithAccessTokenRevocationStrategy": {op.WithAccessTokenRevocationStrategy(op.RevocationStrategyJTIRegistry), "every access token"},
		"WithAccessTokenTTL":                {op.WithAccessTokenTTL(time.Minute), "every access token"},
		"WithACRPolicy":                     {op.WithACRPolicy(op.ACRLevels{"urn:x": op.AAL1}), "the check of the advertised acr values"},
		"WithACRValuesSupported":            {op.WithACRValuesSupported(op.AAL1.ACRURI()), "discovery"},
		"WithAllowInsecureOutboundForDev":   {op.WithAllowInsecureOutboundForDev(op.OutboundBackchannel), "logout delivery when a client is deleted"},
		"WithAllowLocalhostIssuerForDev":    {op.WithAllowLocalhostIssuerForDev(), "the issuer check"},
		"WithAllowLocalhostRedirectURIs":    {op.WithAllowLocalhostRedirectURIs(), "client validation"},
		"WithAllowPrivateNetwork":           {op.WithAllowPrivateNetwork(op.OutboundJWKS), "the fetch of a client's jwks_uri"},
		"WithAuditLogger":                   {op.WithAuditLogger(slog.New(slog.DiscardHandler)), "every audit event"},
		"WithAuthnLockoutStore":             {op.WithAuthnLockoutStore(st.AuthnLockouts()), "a store shared with an OP that has a login flow"},
		"WithBackchannelLogout":             {op.WithBackchannelLogout(op.BackchannelLogout{}), "the deletion of a client"},
		"WithClaimsParameterDisabled":       {op.WithClaimsParameterDisabled(), "/userinfo, for a token of an earlier grant"},
		"WithClaimsSupported":               {op.WithClaimsSupported("email"), "discovery"},
		"WithClock":                         {op.WithClock(fakeClock{now: time.Now()}), "every issued token"},
		"WithCookieKeys":                    {op.WithCookieKeys(newRandomCookieKey(t)), "every sealed value"},
		"WithCORSOrigins":                   {op.WithCORSOrigins("https://app.example.com"), "every CORS request"},
		"WithDefaultLocale":                 {op.WithDefaultLocale(op.LocaleJapanese), "Provider.LocaleResolver"},
		"WithDefaults":                      {op.WithDefaults(op.WithRefreshTokenTTL(time.Hour)), "construction; a default without a use is dropped"},
		"WithDiscoveryMetadata":             {op.WithDiscoveryMetadata(op.DiscoveryMetadata{OPPolicyURI: "https://op.example.com/policy"}), "discovery"},
		"WithDynamicRegistration":           {op.WithDynamicRegistration(op.DynamicRegistration{}), "management of clients registered earlier"},
		"WithEncryptionKeyset":              {op.WithEncryptionKeyset(op.EncryptionKeyset{{KeyID: "enc", PrivateKey: mustECDSA(t, elliptic.P256())}}), "the JWK Set"},
		"WithEndpoints":                     {op.WithEndpoints(op.Endpoints{Token: "/t"}), "routing"},
		"WithFeature":                       {op.WithFeature(feature.Introspect), "routing"},
		"WithGrantManagement":               {op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{op.GrantActionQuery}}), "routing"},
		"WithHighEntropyClientSecrets":      {op.WithHighEntropyClientSecrets(), "client secret checks"},
		"WithIssuer":                        {op.WithIssuer(validIssuer), "every issued token"},
		"WithJWKSHTTPTransport":             {op.WithJWKSHTTPTransport(http.DefaultTransport), "the fetch of a client's jwks_uri"},
		"WithJWKSRotationActive":            {op.WithJWKSRotationActive(func() bool { return true }), "the JWK Set response"},
		"WithKeyset":                        {op.WithKeyset(validKeyset(t)), "every signature"},
		"WithLocaleBundle":                  {op.WithLocaleBundle(bundle), "Provider.LocaleResolver"},
		"WithLogger":                        {op.WithLogger(slog.New(slog.DiscardHandler)), "every log line"},
		"WithMountPrefix":                   {op.WithMountPrefix("/x"), "routing"},
		"WithOpenIDScopeOptional":           {op.WithOpenIDScopeOptional(), "refresh and /userinfo, for an earlier grant"},
		"WithPairwiseSubject":               {op.WithPairwiseSubject(make([]byte, 32)), "the recorded subject strategy"},
		"WithPreferredLocaleStore":          {op.WithPreferredLocaleStore(stubPreferredLocaleStore{}), "Provider.LocaleResolver"},
		"WithProfile":                       {op.WithProfile(profile.OAuth21), "every request"},
		"WithPrometheus":                    {op.WithPrometheus(prometheus.NewRegistry()), "every audit event"},
		"WithProtectedResources":            {op.WithProtectedResources(op.ProtectedResource{Resource: "https://api.example.com"}), "routing"},
		"WithScope":                         {op.WithScope(op.Scope{Name: "read", Public: true}), "every scope check"},
		"WithSessionDurabilityPosture":      {op.WithSessionDurabilityPosture(op.SessionDurabilityDurable), "logout delivery when a client is deleted"},
		"WithSharedSignals":                 {op.WithSharedSignals(), "routing"},
		"WithSigningAlgorithm":              {op.WithSigningAlgorithm(op.AlgES256), "every signature"},
		"WithStaticClients":                 {op.WithStaticClients(op.ConfidentialClient{ID: "cc", Secret: strings.Repeat("s", 32), GrantTypes: []string{grant.ClientCredentials.String()}}), "client lookup"},
		"WithStore":                         {op.WithStore(st), "every request"},
		"WithSubjectGenerator":              {op.WithSubjectGenerator(passthroughGenerator{}), "the recorded subject strategy"},
		"WithSupportedEncryptionAlgs":       {op.WithSupportedEncryptionAlgs(op.EncryptionAlgs{KeyManagement: []string{"ECDH-ES+A128KW"}}), "discovery and client validation"},
		"WithTrustedProxies":                {op.WithTrustedProxies("10.0.0.0/8"), "every request"},
		"WithUserStore":                     {op.WithUserStore(st.Users()), "/userinfo"},

		"WithCIBAGrant":          {op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubCIBAHintResolver{}}), "the grant it adds"},
		"WithCustomGrant":        {op.WithCustomGrant(fakeCustomGrant{name: "urn:example:x"}), "the grant it adds"},
		"WithDeviceCodeGrant":    {op.WithDeviceCodeGrant(op.DeviceCodeGrant{}), "the grant it adds"},
		"WithGrants":             {op.WithGrants(grant.ClientCredentials), "routing"},
		"WithIDJAGIssuance":      {op.WithIDJAGIssuance(stubIDJAGPolicy{}), "the grant it adds"},
		"WithJWTBearerGrant":     {op.WithJWTBearerGrant(validJWTBearerGrant()), "the grant it adds"},
		"WithTokenExchangeGrant": {op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: cimdAllowAllExchange{}}), "the grant it adds"},

		"WithAuthorizationDetailTypes": {detailTypeOption(), "client_credentials"},
		"WithIDTokenScopeClaims":       refused(op.WithIDTokenScopeClaims("email")),
		"WithMTLSProxy":                refused(op.WithMTLSProxy(op.MTLSProxy{HeaderName: "X-Client-Cert", TrustedProxies: []string{"10.0.0.0/8"}})),
		"WithMTLSRootCAs":              refused(op.WithMTLSRootCAs(x509.NewCertPool())),
		"WithRefreshGracePeriod":       refused(op.WithRefreshGracePeriod(time.Second)),
		"WithRefreshTokenOfflineTTL":   refused(op.WithRefreshTokenOfflineTTL(time.Hour)),
		"WithRefreshTokenTTL":          refused(op.WithRefreshTokenTTL(time.Hour)),
		"WithStrictOfflineAccess":      refused(op.WithStrictOfflineAccess()),
		"WithTrustedProxyHosts":        refused(op.WithTrustedProxyHosts("op.example.com")),
	}
	for name, opt := range authorizationCodeOptions() {
		uses[name] = refused(opt)
	}
	return uses
}

// acceptedNotRead holds what nothing reads on the same OP and [op.New] still
// accepts, with the reason: a whole option, or one argument of it after a slash.
// An option whose whole meaning is an absent feature or grant is refused, unless
// its documentation says that it is accepted without effect.
func acceptedNotRead() map[string]optionUse {
	return map[string]optionUse{
		"WithAllowInsecureOutboundForDev/SSF": {op.WithAllowInsecureOutboundForDev(op.OutboundSharedSignals), "only widens the policy of a fetch"},
		"WithAllowPrivateNetwork/JAR":         {op.WithAllowPrivateNetwork(op.OutboundJAR), "only widens the policy of a fetch"},
		"WithEndpoints/PAR":                   {op.WithEndpoints(op.Endpoints{PAR: "/p"}), "other members name mounted endpoints"},
		"WithFeature/JAR":                     {op.WithFeature(feature.JAR), "documented: no effect without authorization_code or CIBA (WithFeature godoc)"},
		"WithDPoPNonceSource":                 {op.WithDPoPNonceSource(stubDPoPNonceSource{}), "documented: no effect without DPoP (WithDPoPNonceSource godoc)"},
	}
}

// TestNew_AcceptsAnArgumentWithoutAUse pins the rows of [acceptedNotRead].
func TestNew_AcceptsAnArgumentWithoutAUse(t *testing.T) {
	t.Parallel()

	for name, use := range acceptedNotRead() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := append(noLoginOpts(t, inmem.New()), op.WithGrants(grant.ClientCredentials))
			option, _, _ := strings.Cut(name, "/")
			if issuer, ok := issuerFor[option]; ok {
				opts = append(opts[1:], op.WithIssuer(issuer))
			}
			if _, err := op.New(op.WithDefaults(opts...), use.opt); err != nil {
				t.Errorf("accepted although nothing reads it (%s), yet refused: %v", use.readBy, err)
			}
		})
	}
}

// TestNew_EveryOptionIsRefusedOrRead pins that no option is accepted and then
// ignored: on an OP with the client_credentials grant and no feature, each one
// is refused, named together with what reads it, or listed in [acceptedNotRead].
func TestNew_EveryOptionIsRefusedOrRead(t *testing.T) {
	t.Parallel()

	uses, unread := optionUses(t, inmem.New()), acceptedNotRead()
	for _, name := range exportedFuncsByResult(t)["Option"] {
		_, used := uses[name]
		if _, accepted := unread[name]; !used && !accepted {
			t.Errorf("%s has no row: say what reads it without its grant or feature, refuse it there, or say where its lack of effect is documented", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(uses)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			use := optionUses(t, st)[name]
			opts := append(noLoginOpts(t, st), op.WithGrants(grant.ClientCredentials))
			if issuer, ok := issuerFor[name]; ok {
				opts = append(opts[1:], op.WithIssuer(issuer))
			}
			_, err := op.New(op.WithDefaults(opts...), use.opt)
			switch {
			case use.readBy == "":
				assertConfigurationError(t, err, name)
			case err != nil:
				t.Errorf("read by %s, yet refused: %v", use.readBy, err)
			}
		})
	}
}
