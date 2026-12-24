package store

// Store is the aggregate interface that bundles every OAuth/OIDC record
// substore an OP backend exposes to the library. End-user records are not
// part of it: they come from the login flow's PrimaryPassword.Store or
// op.WithUserStore. A backend implements Store directly when it owns
// every record kind, or it composes several backends through the composite
// adapter ([github.com/libraz/go-oidc-provider/op/storeadapter/composite])
// to route record kinds to different physical stores. Either way, the
// embedding application passes a single Store value to the library.
//
// # Transactional capability
//
// Implementations used with the browser authorization-code flow MUST also
// implement [Transactional]. The OP rejects that configuration at startup
// otherwise. Backends used only for non-browser grant types may omit the
// extension. The composite adapter keeps atomic-cluster members on one
// anchor and requires that anchor to be transactional: a composition
// whose anchor is not is rejected at construction time. Go has no way to
// drop a method from a type conditionally, so a composite either carries
// BeginTx and can honour it or must refuse to be built.
type Store interface {
	// Clients returns the [ClientStore] for this backend.
	Clients() ClientStore

	// AuthorizationCodes returns the [AuthorizationCodeStore] for this
	// backend. Part of the atomic-routing cluster.
	AuthorizationCodes() AuthorizationCodeStore

	// RefreshTokens returns the [RefreshTokenStore] for this backend.
	// Part of the atomic-routing cluster.
	RefreshTokens() RefreshTokenStore

	// Grants returns the [GrantStore] for this backend. Part of the
	// atomic-routing cluster.
	Grants() GrantStore

	// Sessions returns the [SessionStore] for this backend. Outside the
	// atomic-routing cluster.
	Sessions() SessionStore

	// PushedAuthRequests returns the [PushedAuthRequestStore] for this
	// backend. Part of the atomic-routing cluster.
	PushedAuthRequests() PushedAuthRequestStore

	// Interactions returns the [InteractionStore] for this backend.
	// Outside the atomic-routing cluster.
	Interactions() InteractionStore

	// ConsumedJTIs returns the [ConsumedJTIStore] for this backend.
	// Outside the atomic-routing cluster.
	ConsumedJTIs() ConsumedJTIStore

	// InitialAccessTokens returns the [InitialAccessTokenStore] for
	// this backend. Backends without RFC 7591 Dynamic Client
	// Registration support MAY return nil; the library detects nil at
	// construction time and fails op.WithDynamicRegistration with a
	// clear error rather than panicking later. Outside the
	// atomic-routing cluster.
	InitialAccessTokens() InitialAccessTokenStore

	// RegistrationAccessTokens returns the [RegistrationAccessTokenStore]
	// for this backend. Same nil semantics as
	// [Store.InitialAccessTokens]. Outside the atomic-routing cluster.
	RegistrationAccessTokens() RegistrationAccessTokenStore

	// AccessTokens returns the [AccessTokenRegistry] for this backend.
	// The registry is consulted by the userinfo, introspection, and
	// revocation endpoints, and written by every grant issuance path
	// (RFC 6749 §4.1.2 code-replay revocation, RFC 6819 §5.2.1.1
	// detection invariant). Part of the atomic-routing cluster so token
	// registration and revocation checks share the same backend
	// consistency domain as grants and refresh tokens.
	AccessTokens() AccessTokenRegistry

	// OpaqueAccessTokens returns the [OpaqueAccessTokenStore] for this
	// backend. Backends that never enable op.WithAccessTokenFormat
	// (.../Opaque) MAY return nil; the library detects nil at op.New
	// construction time and rejects opaque-format options that have no
	// place to persist (fail-fast). Part of the atomic-routing cluster.
	OpaqueAccessTokens() OpaqueAccessTokenStore

	// GrantRevocations returns the [GrantRevocationStore] for this
	// backend. The substore powers the grant-tombstone JWT access-token
	// revocation strategy: cascades write one row per revoked grant
	// rather than one row per access token, and /revocation by jti
	// writes a single denylist row. Backends that never enable the
	// grant-tombstone strategy MAY return nil; the library detects nil
	// at op.New construction time and rejects the strategy when its
	// substore is missing (fail-fast). Part of the atomic-routing
	// cluster so tombstone / denylist writes share the consistency
	// domain of the grants and refresh tokens they protect.
	//
	// A grant tombstone also refuses, under every strategy, a code or refresh
	// token that a revocation running at the same moment did not see. Without
	// this substore the OP refuses it by the missing grant record instead,
	// and only for an authorization code and its refresh tokens. The refresh
	// token of a device_code or CIBA redemption is then ended by the
	// revocation's sweep of the stored tokens alone.
	GrantRevocations() GrantRevocationStore

	// Metadata returns the [MetadataStore] for OP-internal key/value
	// state that is neither user data nor token material — currently
	// the subject_mode marker the pairwise immutability gate consults
	// at construction time. Backends that have not yet provisioned
	// the substore MAY return nil; the library detects nil at op.New
	// and skips the immutability gate with a startup warning so the
	// process still boots. Outside the atomic-routing cluster.
	Metadata() MetadataStore

	// DeviceCodes returns the [DeviceCodeStore] for RFC 8628
	// device-authorization records. Backends that have not yet
	// provisioned the substore MAY return nil; the library detects
	// nil at op.New and rejects the device_code grant option with a
	// clear error rather than panicking later. Outside the
	// atomic-routing cluster: the approve→consume CAS in
	// [DeviceCodeStore.Consume] supplies the single-use guarantee on
	// its own.
	DeviceCodes() DeviceCodeStore

	// CIBARequests returns the [CIBARequestStore] for OpenID Connect
	// CIBA Core 1.0 backchannel-authentication records. Backends that
	// have not yet provisioned the substore MAY return nil; the
	// library detects nil at op.New and rejects op.WithCIBAGrant with a
	// clear error rather than panicking later. Outside the
	// atomic-routing cluster for the same reason as
	// [Store.DeviceCodes]: the approve→consume CAS in
	// [CIBARequestStore.Consume] supplies the single-use guarantee on
	// its own.
	CIBARequests() CIBARequestStore
}
