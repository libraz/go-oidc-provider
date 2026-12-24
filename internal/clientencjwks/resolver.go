package clientencjwks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Config configures [New]. The zero value is a hardened production posture:
// deny-list engaged, default timeouts, bounded TTL/LRU cache, and short
// negative caching. Tests opt into more permissive shapes by setting fields
// explicitly.
//
// Every field forwards to internal/rpjwks, which is where the OP-wide
// relying-party JWKS limits are defined; the outbound-encryption side does not
// get to introduce SSRF / DoS surface the inbound side does not have.
type Config struct {
	// Clock drives the JWKS cache TTL. A nil value falls back to
	// [timex.SystemClock]; tests inject a fake clock so cache
	// behaviour is deterministic without sleeping.
	Clock timex.Clock

	// HTTPTimeout caps the per-request budget on the JWKS fetcher.
	// Zero falls back to [rpjwks.DefaultTimeout].
	HTTPTimeout time.Duration

	// JWKSCacheTTL is the maximum in-memory cache lifetime applied to
	// every fetched keyset. An RP advertising a shorter Cache-Control
	// max-age shortens the entry it produced; a longer one is clamped
	// to this value, so a key the RP withdrew stops being used as a
	// JWE recipient within one TTL. Zero falls back to
	// [rpjwks.DefaultTTL].
	JWKSCacheTTL time.Duration

	// JWKSNegativeCacheTTL is the lifetime of a failed remote lookup.
	// Zero falls back to [rpjwks.DefaultNegativeTTL].
	JWKSNegativeCacheTTL time.Duration

	// JWKSCacheMaxEntries bounds the combined positive/negative URL entries.
	// Zero falls back to [rpjwks.DefaultMaxEntries]; non-positive values
	// never disable eviction.
	JWKSCacheMaxEntries int

	// AllowPrivateNetwork, when true, suppresses the SSRF deny-list
	// so deployments that legitimately host RPs on a private LAN
	// can reach those endpoints. Cloud-metadata addresses remain
	// rejected even with this flag set.
	AllowPrivateNetwork bool

	// MaxBodyBytes caps the JWKS body size. Zero falls back to
	// [rpjwks.DefaultMaxBodyBytes].
	MaxBodyBytes int64

	// BaseTransport overrides the [http.RoundTripper] base inside
	// the SSRF-hardened client. Production callers leave it nil; a
	// caller that already maintains an instrumented transport
	// (otelhttp wrap, custom dial pool) injects it here. A
	// [*http.Transport] is cloned with its dial hooks replaced by the
	// dial-time SSRF gate; any other RoundTripper gets the URL-time
	// gate only. See [netsec.Options.BaseTransport].
	BaseTransport http.RoundTripper

	// Fetcher, when set, is the OP-wide relying-party JWKS fetcher this
	// resolver reads through, so a jwks_uri shared with request-object and
	// client-assertion verification is cached and throttled once. Every
	// other fetch field above is then ignored: the shared fetcher carries
	// its own posture.
	Fetcher *rpjwks.Fetcher

	// Policy narrows the (alg, enc) pairs this resolver will build a
	// recipient for, below the internal/jose allow-list. The zero
	// value leaves the full allow-list in force. A pair the policy
	// removed surfaces [ErrAlgNotAllowed], so an operator restriction
	// blocks the outbound JWE instead of only shrinking the discovery
	// advertisement.
	Policy jose.JWEPolicy
}

// Resolver builds a [jose.EncryptionRecipient] for an RP given the
// client record and the registered (alg, enc) pair. The struct is
// safe for concurrent use; callers construct it once at startup and
// share the instance across every outbound-encryption response path.
type Resolver struct {
	fetcher *rpjwks.Fetcher
	policy  jose.JWEPolicy
}

// New returns a resolver wired with the supplied configuration. The
// function applies [Config] defaults for every zero-valued field; a
// zero-valued [Config] is a valid hardened production posture.
func New(cfg Config) *Resolver {
	if cfg.Fetcher != nil {
		return &Resolver{policy: cfg.Policy, fetcher: cfg.Fetcher.WithFetchError(ErrJWKSFetch)}
	}
	return &Resolver{
		policy: cfg.Policy,
		fetcher: rpjwks.New(rpjwks.Config{
			FetchError:          ErrJWKSFetch,
			Clock:               cfg.Clock,
			Timeout:             cfg.HTTPTimeout,
			TTL:                 cfg.JWKSCacheTTL,
			NegativeTTL:         cfg.JWKSNegativeCacheTTL,
			MaxEntries:          cfg.JWKSCacheMaxEntries,
			MaxBodyBytes:        cfg.MaxBodyBytes,
			AllowPrivateNetwork: cfg.AllowPrivateNetwork,
			BaseTransport:       cfg.BaseTransport,
		}),
	}
}

// ResolveRecipient returns the JOSE encryption recipient for client
// given the client's registered (alg, enc) pair. Caller branches on
// the package sentinels via [errors.Is] (see the package doc for the
// full list).
//
// Resolution proceeds in this order:
//
//  1. If alg and enc are both empty the client did not register
//     encryption metadata for this response path; the function
//     surfaces [ErrNoEncryptionConfigured] so the caller skips the
//     JWE wrap.
//  2. Both alg and enc must be on the OP allow-list
//     ([jose.JWEAlg.IsAllowed] /
//     [jose.JWEEnc.IsAllowed]) and must survive
//     [Config.Policy]; a non-empty value outside either surfaces
//     [ErrAlgNotAllowed].
//  3. The JWKS comes from inline JWKs or from JWKsURI through the
//     cache. A client carrying neither or both surfaces
//     [ErrJWKSConfigured].
//  4. The first key with `use=enc` (or empty `use`, per RFC 7517
//     §4.2 — `use` is OPTIONAL) whose `alg` matches or is
//     unspecified wins. No matching key surfaces
//     [ErrNoMatchingKey].
func (r *Resolver) ResolveRecipient(
	ctx context.Context,
	client *store.Client,
	alg, enc string,
) (jose.EncryptionRecipient, error) {
	if alg == "" && enc == "" {
		return jose.EncryptionRecipient{}, ErrNoEncryptionConfigured
	}
	jweAlg, jweEnc, err := validateAlgEnc(alg, enc, r.policy)
	if err != nil {
		return jose.EncryptionRecipient{}, err
	}
	if client == nil {
		return jose.EncryptionRecipient{}, ErrJWKSConfigured
	}
	keys, err := r.resolveJWKS(ctx, client)
	if err != nil {
		return jose.EncryptionRecipient{}, err
	}
	key, ok, weakErr := pickEncryptionKey(keys, jweAlg)
	if weakErr != nil {
		return jose.EncryptionRecipient{}, weakErr
	}
	if !ok {
		return jose.EncryptionRecipient{}, ErrNoMatchingKey
	}
	return jose.EncryptionRecipient{
		Alg:   jweAlg,
		Enc:   jweEnc,
		KeyID: key.KeyID,
		Key:   key.Key,
	}, nil
}

// EncryptNested wraps signed in a JWE addressed to client's registered
// recipient key, using the (alg, enc) pair the caller selects from the
// client's per-response-path metadata. A client that registered no
// encryption for the path ([ErrNoEncryptionConfigured]) gets signed back
// unchanged; every other resolution failure is returned as-is so callers
// can match its sentinel.
func (r *Resolver) EncryptNested(
	ctx context.Context,
	client *store.Client,
	alg, enc, signed string,
) (string, error) {
	return r.Recipient(ctx, client, alg, enc).EncryptNested(signed)
}

// Recipient is the outcome of a key lookup, kept for one or more tokens.
type Recipient struct {
	key jose.EncryptionRecipient
	err error
}

// Recipient is the lookup of [Resolver.EncryptNested] alone, for a caller that
// must not wait for the client's host while it encrypts.
func (r *Resolver) Recipient(ctx context.Context, client *store.Client, alg, enc string) *Recipient {
	key, err := r.ResolveRecipient(ctx, client, alg, enc)
	return &Recipient{key, err}
}

// EncryptNested is [Resolver.EncryptNested] with the key looked up before.
func (p *Recipient) EncryptNested(signed string) (string, error) {
	if errors.Is(p.err, ErrNoEncryptionConfigured) {
		return signed, nil
	}
	if p.err != nil {
		return "", p.err
	}
	out, err := jose.EncryptNestedJWT(signed, p.key)
	if err != nil {
		return "", fmt.Errorf("clientencjwks: encrypt nested jwt: %w", err)
	}
	return out, nil
}

// resolveJWKS returns the parsed JWKS for client under the
// exactly-one-source rule of [rpjwks.Loader.Resolve]; neither or both
// surfaces [ErrJWKSConfigured]. Remote fetches go through the TTL cache
// so a busy outbound path collapses repeated lookups to one network
// round-trip per cache window.
//
// Unlike the inbound verification paths, this one has no
// forced-refresh trigger: encrypting to a superseded key produces no
// local signal, because a stale cached keyset still yields a usable
// recipient. [Config.JWKSCacheTTL] is therefore the whole bound on
// how long a withdrawn recipient key can stay in use, which is why
// an RP's Cache-Control max-age is not allowed to exceed it.
func (r *Resolver) resolveJWKS(
	ctx context.Context,
	client *store.Client,
) (*josev4.JSONWebKeySet, error) {
	keys, err := r.fetcher.ForClient(client).Resolve(ctx, client.JWKs, client.JWKsURI)
	if errors.Is(err, rpjwks.ErrKeySource) {
		return nil, fmt.Errorf("%w: %w", ErrJWKSConfigured, err)
	}
	return keys, err
}

// validateAlgEnc parses raw alg / enc strings against the OP-wide
// JWE allow-list as narrowed by policy. Either side outside the
// resulting set collapses onto [ErrAlgNotAllowed] so an attacker
// probing for sub-causes through the wire response learns nothing
// useful — in particular, "outside the library ceiling" and "removed
// by this deployment" are indistinguishable.
//
// The function tolerates an empty alg / enc only when both are
// empty (handled by the caller). When one side is set the other
// MUST also be set, otherwise the function returns
// [ErrAlgNotAllowed] — partial encryption metadata is a
// configuration bug.
func validateAlgEnc(alg, enc string, policy jose.JWEPolicy) (jose.JWEAlg, jose.JWEEnc, error) {
	if alg == "" || enc == "" {
		return "", "", fmt.Errorf("%w: alg=%q enc=%q (both required)", ErrAlgNotAllowed, alg, enc)
	}
	jweAlg, ok := jose.ParseJWEAlgPolicy(alg, policy)
	if !ok {
		return "", "", fmt.Errorf("%w: alg %q", ErrAlgNotAllowed, alg)
	}
	jweEnc, ok := jose.ParseJWEEncPolicy(enc, policy)
	if !ok {
		return "", "", fmt.Errorf("%w: enc %q", ErrAlgNotAllowed, enc)
	}
	return jweAlg, jweEnc, nil
}

// pickEncryptionKey returns the first key in keys whose `use` is
// "enc" or empty (RFC 7517 §4.2 — `use` is OPTIONAL) and whose
// `alg` matches or is unspecified. The function returns false when
// no key qualifies so the caller surfaces [ErrNoMatchingKey].
//
// The caller is responsible for validating the (alg, enc) pair
// against the OP allow-list before calling this helper; the helper
// does not re-check.
func pickEncryptionKey(keys *josev4.JSONWebKeySet, alg jose.JWEAlg) (josev4.JSONWebKey, bool, error) {
	if keys == nil {
		return josev4.JSONWebKey{}, false, nil
	}
	target := alg.String()
	var weakErr error
	for i := range keys.Keys {
		k := keys.Keys[i]
		if !rpjwks.EncryptionUsable(k.Use) {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != target {
			continue
		}
		if err := jose.AssertJWEAlgKeyShape(alg, k.Key); err != nil {
			weakErr = fmt.Errorf("%w: kid %q: %w", ErrWeakRecipientKey, k.KeyID, err)
			continue
		}
		return k, true, nil
	}
	return josev4.JSONWebKey{}, false, weakErr
}
