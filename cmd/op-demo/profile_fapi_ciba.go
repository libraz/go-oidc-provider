// FAPI-CIBA wiring for op-demo.
//
// This file is the single reference for "what op-demo turns on for the
// fapi-ciba OFCS plan". It pairs with:
//
//   - https://go-oidc-provider.libraz.net/compliance/ofcs            — per-plan PASS/REVIEW/SKIPPED breakdown.
//   - https://go-oidc-provider.libraz.net/compliance/ofcs-reproduce  — step-by-step recipe for running the suite.
//
// CIBA differs from the fapi2-* plans in three significant ways:
//
//  1. The OFCS fapi-ciba-id1 plan inherits FAPI 1.0's hardcoded
//     tls_client_certificate_bound_access_tokens requirement and
//     exposes no sender_constrain variant; op-demo therefore wires
//     feature.MTLS instead of feature.DPoP. Both satisfy WithProfile's
//     "DPoP OR MTLS" disjunctive constraint.
//  2. CIBA clients never visit /authorize. Their seeds carry an empty
//     redirect_uri set and a narrowed grant list (CIBA URN +
//     refresh_token).
//  3. The OFCS plan drives the auth_req_id poll loop without a real
//     authentication device, so op-demo wraps the in-memory
//     CIBARequestStore with cibaAutoApproveStore. Save schedules an
//     out-of-band Approve() after cibaAutoApproveDelay so the OP can
//     simulate a device callback. Production embedders MUST trigger
//     Approve from the user's actual device callback, never from
//     inside the OP process.
//
// OFCS-only test-mode scaffolding (the /_test/ciba-mode handler, the
// reject / slow override scheduler) lives in profile_fapi_ciba_testmode.go
// so an embedder reading this file sees only production-shaped wiring.

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	opgrant "github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
)

// fapiCIBAOptions returns the [op.Option] additions activated when
// -profile=fapi-ciba.
//
// Wiring (everything fapi2 does in the binding-mechanism dimension,
// plus the CIBA grant):
//
//   - op.WithProfile(profile.FAPICIBA) — applies the FAPI alg
//     lockdown and the FAPI-CIBA MUST set. The profile requires the
//     CIBA grant but does not activate it: the grant arrives through
//     op.WithGrants / op.WithCIBAGrant below, and op.New rejects the
//     profile if it is missing.
//   - op.WithFeature(feature.MTLS) — sender constraint; required by
//     fapi-ciba-id1's hardcoded cert-bound check.
//   - op.WithGrants(grant.AuthorizationCode, grant.CIBA,
//     grant.RefreshToken) — advertises the CIBA polling grant and
//     refresh-token rotation in discovery. authorization_code is present
//     so the OP mounts and advertises an authorization endpoint: the OP
//     omits both when no configured grant uses one, and the FAPI-CIBA
//     plan's shared pre-conditions TLS-probe authorization_endpoint
//     before the CIBA exchange they actually test
//     (EnsureTLS12WithFAPICiphers). It also keeps the document complete
//     against OpenID Connect Discovery 1.0 §3, which lists the member as
//     REQUIRED with no CIBA-only exemption. The seeded clients stay
//     CIBA-only — this is a provider-level grant, not a client one.
//   - op.WithCIBAGrant(CIBAGrant{HintResolver: ..., PollInterval: 1s,
//     MaxPollViolations: 50}) — 1 s poll keeps the OFCS plan
//     moving; the auto-approve delay (cfg.cibaAutoApproveDelay) is
//     intentionally longer so the first poll lands authorization_pending.
//     The poll-abuse cap is raised because the OFCS
//     multiple-call-to-token-endpoint module exercises the slow_down
//     ladder more times than the default cap (5) permits, locking the
//     record to access_denied mid-test under the production default.
//   - op.WithDiscoveryMetadata — carries MTLSEndpointAliases with
//     -mtls-listen, nothing without it; see [mtlsEndpointAliases].
func fapiCIBAOptions(cfg runConfig) ([]op.Option, error) {
	var metadata op.DiscoveryMetadata
	if cfg.mtlsListen != "" {
		aliases, err := mtlsEndpointAliases(cfg)
		if err != nil {
			return nil, err
		}
		metadata.MTLSEndpointAliases = aliases
	}
	return []op.Option{
		op.WithProfile(profile.FAPICIBA),
		op.WithFeature(feature.MTLS),
		op.WithGrants(opgrant.AuthorizationCode, opgrant.CIBA, opgrant.RefreshToken),
		op.WithCIBAGrant(op.CIBAGrant{
			HintResolver:      demoHintResolver(),
			PollInterval:      time.Second,
			MaxPollViolations: 50,
		}),
		op.WithDiscoveryMetadata(metadata),
	}, nil
}

// mtlsEndpointAliases names the endpoints a client calls with its
// certificate, at the -mtls-listen port on the issuer's host. The listener
// serves the same handler as the main one, so every path is the canonical
// one.
func mtlsEndpointAliases(cfg runConfig) (map[string]string, error) {
	issuer, err := url.Parse(cfg.issuer)
	if err != nil {
		return nil, fmt.Errorf("op-demo: -issuer: %w", err)
	}
	_, port, err := net.SplitHostPort(cfg.mtlsListen)
	if err != nil {
		return nil, fmt.Errorf("op-demo: -mtls-listen: %w", err)
	}
	base := "https://" + net.JoinHostPort(issuer.Hostname(), port) + cfg.mount
	return map[string]string{
		"token_endpoint":                      base + "/token",
		"backchannel_authentication_endpoint": base + "/bc-authorize",
		"userinfo_endpoint":                   base + "/userinfo",
	}, nil
}

// mtlsAliasServer serves handler to clients that present a certificate. The
// chain is not verified, as on the main listener: only the leaf's
// thumbprint is used.
func mtlsAliasServer(addr string, handler http.Handler) *http.Server {
	tlsConfig := op.FAPITLSConfig()
	tlsConfig.ClientAuth = tls.RequireAnyClientCert
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         tlsConfig,
	}
}

// fapiCIBAClientSeeds returns CIBA-only PrivateKeyJWTClient seeds.
// Two clients are seeded so the OFCS fapi-ciba "another-client-cannot-
// poll" / "another-client-cannot-token" tests have a distinct second
// identity to drive against; each reuses the matching FAPI JWKS so
// OFCS can sign with the same private_key_jwt material.
//
// refresh_token is paired with the CIBA URN so a scope including
// offline_access yields a refresh token in the token response. The
// OFCS happy-flow asserts on that envelope; without refresh_token in
// the registered grants list the OP correctly withholds the refresh
// token but the test fails.
func fapiCIBAClientSeeds(cfg runConfig) ([]op.ClientSeed, error) {
	return privateKeyJWTSeeds([]privateKeyJWTEntry{
		{"demo-fapi-ciba", cfg.fapiClient1JWKS},
		{"demo-fapi-ciba-2", cfg.fapiClient2JWKS},
	}, func(id string, jwks []byte) op.PrivateKeyJWTClient {
		return op.PrivateKeyJWTClient{
			ID:         id,
			JWKS:       jwks,
			Scopes:     fapiScopeCatalog,
			GrantTypes: []string{opgrant.CIBA.String(), "refresh_token"},
		}
	})
}

// clientRegistryProvider and staticClientReconcilerProvider mirror the
// conditional capability accessors composite.Store exposes: a composite
// store's own method set cannot honestly implement store.ClientRegistry or
// store.StaticClientReconciler for every possible Clients route, so it
// reports the capability of the backend actually routed for Clients
// through these accessors instead. op.New resolves both interfaces the
// same way (see the identically-named unexported resolvers in the op
// package), so wrapStoreForCIBA has to check for them too or it rejects
// -store=composite, which op.New itself would accept.
type clientRegistryProvider interface {
	ClientRegistry() (store.ClientRegistry, bool)
}

type staticClientReconcilerProvider interface {
	StaticClientReconciler() (store.StaticClientReconciler, bool)
}

func resolveClientRegistry(s store.Store) (store.ClientRegistry, bool) {
	if registry, ok := s.(store.ClientRegistry); ok {
		return registry, true
	}
	if provider, ok := s.(clientRegistryProvider); ok {
		return provider.ClientRegistry()
	}
	return nil, false
}

func resolveStaticClientReconciler(s store.Store) (store.StaticClientReconciler, bool) {
	if reconciler, ok := s.(store.StaticClientReconciler); ok {
		return reconciler, true
	}
	if provider, ok := s.(staticClientReconcilerProvider); ok {
		return provider.StaticClientReconciler()
	}
	return nil, false
}

// wrapStoreForCIBA wraps the in-memory store with cibaAutoApproveStore
// so Save schedules an out-of-band approval after cfg.cibaAutoApproveDelay.
// The wrapper exists because OFCS drives the fapi-ciba plan without a
// real authentication device — the approval has to come from inside
// op-demo to make the flow progress.
//
// The post-save scheduler is [scheduleHarness] (defined in
// profile_fapi_ciba_testmode.go) so the OFCS runner can override
// device-side outcomes per module via /_test/ciba-mode. With no
// override posted the behaviour matches [scheduleApprove] — the
// production-shaped reference an embedder would copy.
// The wrapper embeds store.Store, whose method set is only the
// mandatory contract. Every optional capability — dynamic
// registration, static-client reconciliation, transactions — is
// discovered by op.New through a type assertion against the concrete
// store, so anything the wrapper does not re-declare vanishes the
// moment the store is wrapped. Two of those failures are silent
// (op.New quietly drops transaction staging and the atomic seed path)
// and one is loud (dynamic registration refuses to boot), which is the
// only reason this was ever noticed. Rather than enumerate the
// combinations an arbitrary backend might support, op-demo requires
// the full set: both backends it can be built with provide it, and a
// missing one is a wiring mistake worth failing on.
func wrapStoreForCIBA(
	ctx context.Context,
	cfg runConfig,
	base store.Store,
	logger *slog.Logger,
) (store.Store, error) {
	registry, ok := resolveClientRegistry(base)
	if !ok {
		return nil, errors.New("op-demo: CIBA store wrapper requires a store.ClientRegistry backend")
	}
	reconciler, ok := resolveStaticClientReconciler(base)
	if !ok {
		return nil, errors.New("op-demo: CIBA store wrapper requires a store.StaticClientReconciler backend")
	}
	transactional, ok := base.(store.Transactional)
	if !ok {
		return nil, errors.New("op-demo: CIBA store wrapper requires a store.Transactional backend")
	}
	lockouts, ok := base.(store.AuthnLockoutProvider)
	if !ok {
		return nil, errors.New("op-demo: CIBA store wrapper requires a store.AuthnLockoutProvider backend")
	}
	return &cibaAutoApproveStore{
		Store:         base,
		registry:      registry,
		reconciler:    reconciler,
		transactional: transactional,
		lockouts:      lockouts,
		auto: &autoApprovingCIBA{
			inner:    base.CIBARequests(),
			delay:    cfg.cibaAutoApproveDelay,
			ctx:      ctx,
			log:      logger,
			postSave: scheduleHarness,
		},
	}, nil
}

// isCIBAProfile reports whether the profile name selects FAPI-CIBA.
// The predicate gates store wrapping in [buildOPStore], CIBA-only
// client seeding in [buildClientSeeds], and the conditional mount of
// the OFCS test-mode handler in [main.run].
func isCIBAProfile(name string) bool {
	return name == profileNameFAPICIBA
}

// demoHintResolver returns a [op.HintResolver] that maps the
// well-known login_hint "demo" (and the seed user's username) to the
// seed subject. Any other hint resolves to op.ErrUnknownCIBAUser so
// the OP returns the unknown_user_id wire code.
func demoHintResolver() op.HintResolver {
	return op.HintResolverFunc(func(_ context.Context, _ op.HintKind, value string) (string, error) {
		switch value {
		case demoUsername, demoSubject, "demo-user@example.com":
			return demoSubject, nil
		}
		return "", op.ErrUnknownCIBAUser
	})
}

// cibaAutoApproveStore embeds the backend's store.Store and overrides
// CIBARequests so the OP receives the auto-approving wrapper while every
// other substore is promoted unchanged. The wrapper exists so op-demo can
// simulate an authentication-device approval out-of-band, which is the
// shape the OFCS fapi-ciba plan expects: poll mode, first poll lands
// authorization_pending, a follow-up poll observes Approved.
//
// Production embedders MUST trigger Approve from the user's device
// callback (push-notification handler, IVR endpoint, etc.) — never
// from inside the OP process.
type cibaAutoApproveStore struct {
	store.Store
	auto *autoApprovingCIBA

	// Re-declared so the optional capabilities survive the wrap; see
	// the comment on [wrapStoreForCIBA] for why embedding alone loses
	// them.
	registry      store.ClientRegistry
	reconciler    store.StaticClientReconciler
	transactional store.Transactional
	lockouts      store.AuthnLockoutProvider
}

// CIBARequests overrides the embedded store's method so the
// [store.Store] the OP is configured with receives the wrapped
// substore.
func (s *cibaAutoApproveStore) CIBARequests() store.CIBARequestStore {
	return s.auto
}

// GetClient forwards to the backend's [store.ClientStore]. Both
// [store.ClientRegistry] and [store.StaticClientReconciler] embed it,
// so without this the wrapper satisfies neither.
func (s *cibaAutoApproveStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return s.registry.GetClient(ctx, id)
}

// RegisterClient forwards to the backend's [store.ClientRegistry].
func (s *cibaAutoApproveStore) RegisterClient(ctx context.Context, c *store.Client) error {
	return s.registry.RegisterClient(ctx, c)
}

// UpdateClient forwards to the backend's [store.ClientRegistry].
func (s *cibaAutoApproveStore) UpdateClient(ctx context.Context, c *store.Client) error {
	return s.registry.UpdateClient(ctx, c)
}

// DeleteClient forwards to the backend's [store.ClientRegistry].
func (s *cibaAutoApproveStore) DeleteClient(ctx context.Context, id string) error {
	return s.registry.DeleteClient(ctx, id)
}

// ReconcileStaticClients forwards to the backend's
// [store.StaticClientReconciler] so op.WithStaticClients keeps its
// atomic seed path.
func (s *cibaAutoApproveStore) ReconcileStaticClients(ctx context.Context, clients []*store.Client) error {
	return s.reconciler.ReconcileStaticClients(ctx, clients)
}

// AuthnLockouts forwards to the wrapped store's lockout substore, which
// op.New requires for the password login flow.
func (s *cibaAutoApproveStore) AuthnLockouts() store.AuthnLockoutStore {
	return s.lockouts.AuthnLockouts()
}

// BeginTx forwards to the backend's [store.Transactional] so the token
// endpoint keeps staging its mutations behind a transaction.
func (s *cibaAutoApproveStore) BeginTx(ctx context.Context) (store.Tx, error) {
	return s.transactional.BeginTx(ctx)
}

// autoApprovingCIBA wraps store.CIBARequestStore. Save delegates to the
// inner substore and, on success, dispatches postSave in a goroutine
// to simulate a device callback. The default postSave
// ([scheduleApprove]) waits a.delay then approves — the shape a
// production embedder would copy. op-demo installs [scheduleHarness]
// instead so OFCS can drive deny / slow outcomes; with no override
// posted scheduleHarness behaves identically to scheduleApprove.
//
// ctx is the parent op-demo context: when run() returns, pending
// approvals abort instead of leaking goroutines.
type autoApprovingCIBA struct {
	inner store.CIBARequestStore
	delay time.Duration
	ctx   context.Context //nolint:containedctx // dev-only binary; lifetime is bounded to run().
	log   *slog.Logger

	// postSave runs in a goroutine after every successful Save. nil
	// falls back to [scheduleApprove]. The OFCS harness installs
	// [scheduleHarness] (see profile_fapi_ciba_testmode.go).
	postSave func(*autoApprovingCIBA, string, string)
}

// Save delegates to the inner substore and, on success, schedules the
// configured post-save action in a goroutine.
func (a *autoApprovingCIBA) Save(ctx context.Context, req *store.CIBARequest) error {
	if err := a.inner.Save(ctx, req); err != nil {
		return err
	}
	sched := a.postSave
	if sched == nil {
		sched = scheduleApprove
	}
	go sched(a, req.ID, req.Subject)
	return nil
}

// scheduleApprove is the production-shaped post-save scheduler: wait
// a.delay, then call Approve on the inner store. Production embedders
// implement the equivalent shape on their authentication-device callback
// path; this helper simulates that callback for op-demo because there
// is no real device under the OFCS conformance harness.
func scheduleApprove(a *autoApprovingCIBA, authReqID, subject string) {
	if a.wait(a.delay) {
		a.runApprove(authReqID, subject)
	}
}

// wait blocks for d and reports whether it elapsed; it returns false when
// the op-demo context ended first, so a pending device callback aborts
// instead of leaking a goroutine.
func (a *autoApprovingCIBA) wait(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-a.ctx.Done():
		return false
	}
}

// runApprove calls Approve on the inner substore and logs the outcome
// through [autoApprovingCIBA.logOutcome]. authTime is left zero: this
// binary is a smoke-test fixture, the forbidigo gate blocks direct
// time.Now in cmd/, and a zero AuthTime omits the auth_time claim — which
// suits a demo that never asserts the value. The acr is the AAL1 URI the
// demo advertises, the level its simulated device authentication reaches.
func (a *autoApprovingCIBA) runApprove(authReqID, subject string) {
	err := a.inner.Approve(a.ctx, authReqID, subject, op.AAL1.ACRURI(), time.Time{})
	a.logOutcome(err, authReqID, "ciba auto-approved", "ciba auto-approve failed", slog.String("subject", subject))
}

// logOutcome logs the result of a simulated device callback at the level
// matching its severity: Info on success (with attrs), Warn on a real
// failure, silent on the conflict/not-found shapes that a parallel state
// change can produce.
func (a *autoApprovingCIBA) logOutcome(err error, authReqID, succeeded, failed string, attrs ...any) {
	prefix := slog.String("auth_req_id_prefix", safeAuthReqIDPrefix(authReqID))
	switch {
	case err == nil:
		a.log.Info(succeeded, append([]any{prefix}, attrs...)...)
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrNotFound):
	default:
		a.log.Warn(failed, prefix, slog.String("err", err.Error()))
	}
}

func (a *autoApprovingCIBA) FindByAuthReqID(ctx context.Context, id string) (*store.CIBARequest, error) {
	return a.inner.FindByAuthReqID(ctx, id)
}

func (a *autoApprovingCIBA) Approve(ctx context.Context, id, subject, acr string, authTime time.Time) error {
	return a.inner.Approve(ctx, id, subject, acr, authTime)
}

func (a *autoApprovingCIBA) Deny(ctx context.Context, id, reason string) error {
	return a.inner.Deny(ctx, id, reason)
}

func (a *autoApprovingCIBA) RecordPoll(ctx context.Context, id string, when time.Time, nextInterval time.Duration) error {
	return a.inner.RecordPoll(ctx, id, when, nextInterval)
}

func (a *autoApprovingCIBA) IncrementPollViolation(ctx context.Context, id string) (uint8, error) {
	return a.inner.IncrementPollViolation(ctx, id)
}

func (a *autoApprovingCIBA) Consume(ctx context.Context, id string) (*store.CIBARequest, error) {
	return a.inner.Consume(ctx, id)
}

// safeAuthReqIDPrefix returns the first 8 characters of an
// auth_req_id followed by an ellipsis. The full value is a bearer
// secret; logging only a prefix lets correlated lines stay readable
// without exposing the secret in the demo log.
func safeAuthReqIDPrefix(id string) string {
	const n = 8
	if len(id) <= n {
		return ""
	}
	return id[:n] + "…"
}
