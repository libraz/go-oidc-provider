// Package op provides an OpenID Connect Provider (Authorization Server) that
// can be embedded in a Go HTTP server as a standard [http.Handler].
//
// The package is framework-agnostic: [New] returns an [http.Handler] that you
// can mount on net/http, chi, gin, or any other router. The library does not
// own user accounts, persistent storage, or the consent UI; users plug in
// those pieces through small interfaces in op/store and op/interaction.
//
// # Status
//
// The public API follows Semantic Versioning: a breaking change to anything
// documented here requires a major version, and every such change is recorded
// in CHANGELOG.md.
//
// There is one exemption, and it is enumerated rather than described. A symbol
// whose godoc begins with "Experimental:" may change in a minor release; the
// same marker on a package doc exempts everything that package declares. The
// complete set is generated from those markers into api/experimental.txt and
// diffed by the build, so the exemption cannot grow without the diff showing
// it. Everything absent from that file is stable. The exempt surface today is
// Grant Management ([GrantManagementAction] and [WithGrantManagement]), Client
// ID Metadata Documents ([WithClientIDMetadataDocuments]), the ID-JAG profile
// of the JWT bearer grant together with ID-JAG issuance through token
// exchange, and the RISC event types ([AccountDisabled] and its siblings)
// delivered through Shared Signals: each tracks an external draft whose wire
// shape may still change, so its stability is not this library's to promise.
//
// # Quickstart
//
//	handler, err := op.New(
//	    op.WithIssuer("https://idp.example.com"),
//	    op.WithKeyset(myKeyset),
//	    op.WithStore(myStore),
//	    op.WithCookieKeys(myAES256GCMKey),
//	    op.WithLoginFlow(op.LoginFlow{
//	        Primary: op.PrimaryPassword{Store: myUserPasswordStore},
//	    }),
//	    op.WithProfile(profile.OAuth21),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	http.ListenAndServe(":8080", handler)
//
// [New] returns a [*Provider], which serves as the [http.Handler] above and
// carries the one lifecycle seam the library has: [Provider.Shutdown] waits
// for the work the Provider does on its own account (back-channel logout
// deliveries, the clean-ups a request owes after its client has left and,
// under [WithSharedSignals], the SSF push worker). A process that exits, or
// closes its store, the moment its listener closes can drop queued Logout
// Tokens and leave the tokens of a replayed code valid. Stop accepting
// requests first, then drain, and close the store last:
//
//	err := errors.Join(
//	    within(90*time.Second, srv.Shutdown),      // stop accepting
//	    within(90*time.Second, provider.Shutdown), // then drain
//	)
//	if err == nil {
//	    db.Close() // only once both returned nil
//	}
//
// where within calls the function with a context that ends after that time.
// Both calls return as soon as nothing is left to wait for; [Provider.Shutdown]
// explains the 90 seconds and what it does not wait for. An error means that
// work may still be using the store. The time a supervisor grants before it
// kills the process has to cover both calls, and is often shorter by default.
//
// Shutdown is safe to call on any provider, so wire it in unconditionally.
//
// [WithLoginFlow] declares how a browser session authenticates. It is outside
// the required set because an OP serving only client_credentials has no user
// to authenticate. Enable the authorization_code grant without one, however,
// and [New] refuses to construct: an OP that can start an authorization it has
// no credential to finish is exactly the zero-value start the boot contract
// exists to exclude. The reverse is refused too: options that need the
// authorization_code grant, such as [WithUI] or
// [WithClientIDMetadataDocuments], set while it is off ([WithGrants] replaces
// the defaults) make [New] return [ErrAuthorizationCodeGrantRequired].
// [PrimaryPassword] is the usual starting point; further factors attach as
// [Rule] entries.
//
// # Where to start
//
// Most options in this package serve one feature each. A typical deployment
// sets these and leaves the rest at their defaults:
//
//   - [WithIssuer], [WithStore], [WithKeyset]: always required.
//   - [WithCookieKeys]: required while the authorization_code grant is enabled.
//   - [WithLoginFlow]: how a user signs in; [PrimaryPassword] reads your own
//     users table, and the claims come from the same store.
//   - [WithStaticClients]: the relying parties known at deploy time.
//   - [WithProfile]: the security profile, checked against everything else;
//     without one, New applies profile.OAuth21 (PKCE on every code request),
//     and profile.OIDCCore declares the PKCE-optional OIDC Core shape.
//   - [WithLogger]: where operational logs go; without it, construction-time
//     diagnostics go to [slog.Default] and request-time logs and audit records
//     are discarded, which New warns about ([WithAuditLogger] keeps the audit
//     stream on its own, which does not name the cause of an internal fault).
//   - Expired records: New schedules no sweep of the store. Run the one your
//     store offers, such as Store.RunGC of the SQL adapter, or its tables keep
//     growing.
//   - [WithMountPrefix], [WithTrustedProxies]: where the OP mounts and which
//     reverse proxies it trusts.
//   - [WithUI]: your own login and consent pages in place of the built-in
//     ones — templates over them, a SPA, or your own driver.
//   - When a user leaves: make the user store answer [store.ErrNotFound],
//     then call [Provider.RevokeSubject] to disable or
//     [Provider.ForgetSubject] (which revokes too) to erase.
//
// End-user records come from [PrimaryPassword]'s Store or from
// [WithUserStore]; [WithStore] holds only the OP's own records. Set
// [WithUserStore] when claims live apart from the credentials, or when no
// [PrimaryPassword] resolves users (passkey-only, device code, CIBA); [New]
// refuses a configuration that can resolve a user but has neither.
// [NewReloadable] replaces [New] when keys or options change without a
// restart.
//
// # Option groups
//
// Every top-level option, grouped by purpose:
//
//   - Required: [WithIssuer], [WithStore], [WithKeyset]. [WithCookieKeys] and
//     [WithLoginFlow] join them while the authorization_code grant is enabled.
//   - Login and UI: [WithCookieKeys], [WithLoginFlow], [WithMFAEncryptionKeys],
//     [WithAuthnLockoutStore], [WithLoginAttemptObserver], [WithUserStore],
//     [WithUI], [WithInteractions], [WithLogoutUI], [WithDefaultLocale],
//     [WithLocaleBundle], [WithPreferredLocaleStore].
//   - Clients: [WithStaticClients], [WithHighEntropyClientSecrets],
//     [WithFirstPartyClients], [WithDynamicRegistration],
//     [WithClientIDMetadataDocuments], [WithProtectedResources], [WithScope],
//     [WithSubjectGenerator], [WithPairwiseSubject].
//   - Grants and flows: [WithGrants], [WithFeature], [WithCIBAGrant],
//     [WithDeviceCodeGrant], [WithJWTBearerGrant], [WithIDJAGIssuance],
//     [WithCustomGrant], [WithTokenExchangeGrant],
//     [WithAuthorizationDetailTypes], [WithGrantManagement], [WithPARTTL].
//   - Tokens and hardening: [WithProfile], [WithSigningAlgorithm],
//     [WithAccessTokenTTL], [WithRefreshTokenTTL], [WithRefreshTokenOfflineTTL],
//     [WithRefreshGracePeriod], [WithStrictOfflineAccess],
//     [WithAccessTokenFormat], [WithAccessTokenFormatPerAudience],
//     [WithAccessTokenRevocationStrategy], [WithIDTokenScopeClaims],
//     [WithOpenIDScopeOptional], [WithDPoPNonceSource], [WithMTLSProxy],
//     [WithMTLSRootCAs], [WithEncryptionKeyset], [WithSupportedEncryptionAlgs],
//     [WithJWKSHTTPTransport].
//   - Logout and sessions: [WithSessionDurabilityPosture],
//     [WithBackchannelLogout], [WithSharedSignals].
//   - Network reach (for relying parties on a private network; legitimate in
//     production): [WithAllowPrivateNetwork] with one or more [OutboundTarget]
//     values, and [WithAllowLocalhostRedirectURIs] for native clients that
//     listen on localhost.
//   - Development only: [WithAllowLocalhostIssuerForDev],
//     [WithAllowInsecureOutboundForDev].
//   - Operations and observability: [WithLogger], [WithAuditLogger],
//     [WithPrometheus], [WithClock], [WithMountPrefix], [WithEndpoints],
//     [WithTrustedProxies], [WithTrustedProxyHosts], [WithCORSOrigins],
//     [WithJWKSRotationActive], [WithDiscoveryMetadata], [WithClaimsSupported],
//     [WithACRValuesSupported], [WithClaimsParameterDisabled],
//     [WithACRPolicy], [WithDefaults].
//
// Grant types are enabled three ways. [WithGrants] selects the core set
// (authorization_code, refresh_token, client_credentials). Grants that carry
// configuration have a dedicated option instead: [WithCIBAGrant],
// [WithDeviceCodeGrant], [WithJWTBearerGrant], [WithTokenExchangeGrant] and
// [WithCustomGrant]. Protocol
// features that extend the core grants, such as PAR, DPoP and JAR, are switched
// on with [WithFeature].
//
// # Local development
//
// The defaults are tuned for production (https-only, public-network-only).
// Three opt-in options widen the gates for demos and CI fixtures bound to
// the loopback interface:
//
//   - [WithAllowLocalhostRedirectURIs] admits the textual "localhost" host
//     in redirect_uri and post_logout_redirect_uris values (the IP literals
//     127.0.0.1 and [::1] are admitted on the http loopback carve-out
//     without it, except for web clients under a FAPI profile).
//   - [WithAllowLocalhostIssuerForDev] admits the textual "localhost" host in
//     an http issuer. A local WebAuthn deployment needs it: a Relying Party
//     ID must be a domain, so an http issuer on an IP literal has none to
//     pair with. [New] refuses it unless the issuer is http://localhost.
//   - [WithAllowInsecureOutboundForDev] with [OutboundBackchannel] admits
//     http:// loopback URLs for backchannel_logout_uri at registration time
//     and narrows the deliverer's SSRF gate to loopback so a stub RP on
//     127.0.0.1 can receive the logout token POST. Every other private range
//     stays refused; reaching one is [WithAllowPrivateNetwork] with
//     [OutboundBackchannel]. With [OutboundSharedSignals] it admits http://
//     and loopback push endpoints for shared-signals streams. Both require a
//     development issuer.
//
// Production embedders leave the development options off and front their RPs
// over TLS; [WithAllowLocalhostRedirectURIs] is the one that can be legitimate
// there, for native clients that bind a loopback listener to "localhost".
//
// # Standards
//
// The library targets OpenID Connect Core 1.0, OAuth 2.0 (RFC 6749) and the
// OAuth 2.0 Security Best Current Practices (RFC 9700), and the FAPI 2.0
// Baseline and Message Signing profiles.
package op
