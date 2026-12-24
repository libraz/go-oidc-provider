package rpjwks

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/netsec"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/securefetch"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// The limits every relying-party JWKS fetch is subject to. They live here
// rather than at the call sites so the three OP surfaces that resolve a
// jwks_uri cannot drift apart: a value that is safe for request objects is by
// construction the value the token endpoint and the encryption path use too.
const (
	// DefaultTimeout caps the total time one fetch may take, including connect,
	// TLS, and body read. It is independent of the inbound request's budget, so
	// a slowloris RP cannot stall an OP request thread regardless of whatever
	// timeouts the embedder configured on its own server.
	DefaultTimeout = securefetch.DefaultTimeout

	// DefaultTTL is the longest a fetched keyset stays cached when the caller
	// configures no TTL of its own. Short enough that a key rotation propagates
	// without operator intervention, long enough that the common case costs no
	// network round-trip. A response advertising a shorter Cache-Control
	// max-age is cached for that shorter time; a longer one is clamped here.
	DefaultTTL = remotecache.DefaultTTL

	// DefaultNegativeTTL caps how long a fetch failure is cached against a URL.
	// The negative cache defeats amplification: a peer replaying a request that
	// names an unreachable jwks_uri would otherwise cost one outbound socket per
	// inbound request. A few seconds collapses bursts without delaying recovery
	// from a transient RP outage noticeably.
	DefaultNegativeTTL = remotecache.DefaultNegativeTTL

	// DefaultMaxEntries bounds the cache's URL cardinality. Positive and
	// negative entries share the budget and eviction is least-recently-used, so
	// hostile registrations can neither grow process memory without bound nor
	// choose which client's keyset gets dropped.
	DefaultMaxEntries = remotecache.DefaultMaxEntries

	// DefaultMaxBodyBytes caps the response body at 64 KiB. Real keysets are
	// well under 4 KiB, and MaxKeys bounds the member count independently; the
	// ceiling exists to bound memory against a malicious or misconfigured peer.
	DefaultMaxBodyBytes = securefetch.DefaultMaxBody

	// DefaultMaxInflight bounds the number of distinct remote URL loads that
	// may be in flight across all Fetcher instances in this process. The
	// nonblocking gate fails closed when saturated; callers can retry without
	// turning a burst of open-DCR URLs into an unbounded socket/goroutine fanout.
	DefaultMaxInflight = remotecache.DefaultMaxInflight

	// MaxKeys bounds how many members a keyset may declare, in addition to the
	// body cap. It is not configurable: no deployment has a reason to publish
	// more, and a per-caller override would be exactly the drift this package
	// exists to remove.
	MaxKeys = 64

	// ForcedRefreshInterval throttles [Loader.FetchFresh] per URL. The forced
	// path exists for a legitimate reason — a signature naming a key the cached
	// set does not contain is evidence the RP rotated — but the trigger is
	// attacker-supplied, so without a throttle a peer minting signatures with
	// random key ids turns each one into an outbound request at the RP's host.
	// The interval is per URL and never consults the key id, so N distinct
	// unknown ids inside one window still cost exactly one round-trip, while a
	// genuine rotation still propagates within seconds.
	ForcedRefreshInterval = 20 * time.Second
)

// ErrFetch is the sentinel a [Fetcher] wraps its failures in when the caller
// left [Config.FetchError] unset.
var ErrFetch = errors.New("rpjwks: jwks fetch failed")

// ErrOverloaded identifies a transient refusal caused by the shared
// in-flight URL-load bound. It is intentionally distinct from an upstream
// fetch failure so the cache never negative-caches capacity pressure.
var ErrOverloaded = remotecache.ErrOverloaded

// TransientError marks a failure that callers should retry rather than treat
// as evidence that the RP's JWKS document is bad: a load refused for capacity,
// or a panic of the embedder's transport.
type TransientError struct {
	Cause error
}

func (e *TransientError) Error() string {
	if e == nil || e.Cause == nil {
		return "rpjwks: transient fetch failure"
	}
	return e.Cause.Error()
}

func (e *TransientError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// IsKeySourceUnavailable reports whether err is a fetch-capacity refusal or a
// recovered panic of the transport: a server-side fault the client cannot fix,
// which callers answer as retryable rather than as bad client keys.
func IsKeySourceUnavailable(err error) bool {
	var transient *TransientError
	return errors.Is(err, ErrOverloaded) || errors.As(err, &transient)
}

// Temporary allows legacy retry loops to recognise the error without
// depending on the concrete type. It is deliberately not used by the cache;
// [Config] installs the more precise errors.Is filter below.
func (*TransientError) Temporary() bool { return true }

// errNoKeySet reports that the cache returned success without a keyset, which
// would be an internal inconsistency rather than an upstream condition.
var errNoKeySet = errors.New("cache returned no keyset")

// Config configures [New]. The zero value is a hardened production posture:
// deny-list engaged, default limits, bounded TTL/LRU cache, short negative
// caching. Every duration and size field falls back to its package default when
// left zero; a negative value never disables the bound.
type Config struct {
	// FetchError is the sentinel every failure this fetcher returns wraps, so a
	// calling package keeps its own errors.Is contract while sharing one
	// implementation. Nil falls back to [ErrFetch].
	FetchError error

	// Clock drives the cache TTLs and the forced-refresh throttle. Nil falls
	// back to [timex.SystemClock]; tests inject a fake clock so cache behaviour
	// is deterministic without sleeping.
	Clock timex.Clock

	// Timeout caps one outbound fetch. Zero falls back to [DefaultTimeout].
	Timeout time.Duration

	// TTL is the maximum cache lifetime of a fetched keyset. A response
	// advertising a shorter Cache-Control max-age shortens the entry it
	// produced; a longer one is clamped to this value, so the OP — not the
	// relying party — decides how long a withdrawn key may keep working.
	// Zero falls back to [DefaultTTL].
	TTL time.Duration

	// NegativeTTL is the lifetime of a cached fetch failure. Zero falls back to
	// [DefaultNegativeTTL].
	NegativeTTL time.Duration

	// MaxEntries bounds the combined positive/negative URL cardinality. Zero
	// falls back to [DefaultMaxEntries].
	MaxEntries int

	// MaxBodyBytes caps the response body. Zero falls back to
	// [DefaultMaxBodyBytes].
	MaxBodyBytes int64

	// MaxInflight bounds this fetcher's contribution to the process-wide
	// nonblocking URL-load gate. Zero or a negative value uses
	// [DefaultMaxInflight]. The shared gate always applies, so increasing this
	// value cannot raise the process-wide default; values above the default are
	// clamped, while a smaller value is useful for an individual caller that
	// needs a tighter budget.
	MaxInflight int

	// AllowPrivateNetwork lifts the SSRF deny-list so a deployment that
	// legitimately hosts its RPs on a private LAN can reach them. Cloud-metadata
	// addresses remain rejected even with this set.
	AllowPrivateNetwork bool

	// OptIn spells the public option that sets AllowPrivateNetwork; a
	// deny-list refusal names it. See [netsec.Options.OptIn].
	OptIn string

	// Logger receives one WARN per deny-list refusal of a fetch. Nil
	// discards. Because the record is written by the cache loader, a
	// refused URL logs at most once per [Config.NegativeTTL].
	Logger *slog.Logger

	// BaseTransport overrides the [http.RoundTripper] the SSRF-hardened client
	// is built on. Production callers leave it nil; a caller that needs a
	// private CA (an internal CA-issued RP endpoint, a conformance harness with
	// a self-signed cert) or an already-instrumented transport injects one here.
	// A [*http.Transport] is cloned with its dial hooks replaced by the
	// dial-time SSRF gate; any other RoundTripper gets the URL-time gate on
	// every request and redirect hop only. See [netsec.Options.BaseTransport].
	BaseTransport http.RoundTripper
}

// entry is the cached projection of one keyset: the parsed keys plus the ETag
// the upstream advertised, so an expired entry can be revalidated with a
// conditional GET instead of a full re-download.
type entry struct {
	keys *josev4.JSONWebKeySet
	etag string
}

// Fetcher resolves a relying party's jwks_uri into parsed keys, with caching,
// singleflight collapsing, the SSRF envelope, and the package limits applied.
// It is safe for concurrent use; callers construct one at startup and share it
// across every path that resolves the same population of clients, each through
// its own [Fetcher.WithFetchError] view.
type Fetcher struct {
	*shared
	fetchErr error
	loads    remotecache.LoadGate
}

// shared is the state every [Fetcher.WithFetchError] view of one fetcher
// reads: the cache, the forced-refresh throttle and the HTTP client.
type shared struct {
	cache  *remotecache.Cache[*entry]
	forced *remotecache.Cache[struct{}]
	// forcedMu makes the throttle's check-and-record atomic, so a burst of
	// concurrent forced refreshes cannot each observe an empty slot.
	forcedMu sync.Mutex

	timeout time.Duration
	// ttl is the effective [Config.TTL]. It is both the lifetime of an entry
	// whose response advertised nothing and the ceiling every advertised
	// max-age is clamped to, so no RP can hold a keyset in the cache longer
	// than the OP configured.
	ttl     time.Duration
	maxBody int64

	// clientOnce / client wire the lazy [*securefetch.Client] construction so a
	// caller can flip the posture setters after [New] returned but before the
	// first fetch without re-allocating the client on every fetch.
	clientOnce sync.Once
	client     *securefetch.Client

	allowPrivate  bool
	optIn         string
	logger        *slog.Logger
	baseTransport http.RoundTripper
}

// New returns a fetcher with the [Config] defaults applied.
func New(cfg Config) *Fetcher {
	if cfg.FetchError == nil {
		cfg.FetchError = ErrFetch
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.NegativeTTL <= 0 {
		cfg.NegativeTTL = DefaultNegativeTTL
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxEntries
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return &Fetcher{fetchErr: cfg.FetchError, loads: remotecache.SharedLoadGate(cfg.MaxInflight), shared: &shared{
		cache: remotecache.New[*entry](remotecache.Config{
			Clock:       cfg.Clock,
			TTL:         cfg.TTL,
			NegativeTTL: cfg.NegativeTTL,
			MaxEntries:  cfg.MaxEntries,
			Logger:      cfg.Logger,
			ShouldCacheError: func(err error) bool {
				// Capacity pressure is a local transient, not an upstream
				// document failure. Never let one saturated request suppress
				// later callers during the negative-cache window.
				return !errors.Is(err, ErrOverloaded)
			},
		}),
		forced: remotecache.New[struct{}](remotecache.Config{
			Clock:      cfg.Clock,
			TTL:        ForcedRefreshInterval,
			MaxEntries: cfg.MaxEntries,
			Logger:     cfg.Logger,
		}),
		timeout:       cfg.Timeout,
		ttl:           cfg.TTL,
		maxBody:       cfg.MaxBodyBytes,
		allowPrivate:  cfg.AllowPrivateNetwork,
		optIn:         cfg.OptIn,
		logger:        cfg.Logger,
		baseTransport: cfg.BaseTransport,
	}}
}

// WithFetchError returns a view of f that shares its cache, forced-refresh
// throttle and HTTP client but wraps failures in sentinel, so each surface
// keeps its own errors.Is contract over one cache entry per jwks_uri.
func (f *Fetcher) WithFetchError(sentinel error) *Fetcher {
	if sentinel == nil {
		sentinel = ErrFetch
	}
	view := *f
	view.fetchErr = sentinel
	return &view
}

// Loader loads keysets through a [Fetcher]'s cache and throttle on one load
// budget. A Fetcher loads nothing itself, so every load states through
// [Fetcher.ForClient] or [Fetcher.ForConfigured] whose URL it follows.
type Loader struct {
	*Fetcher
	loads remotecache.LoadGate
}

// ForClient returns the loader for the keys client registered. It draws on
// the budget [remotecache.ClientLoadGate] picks for client, so clients known
// only from their metadata document cannot use up the slots of registered
// ones.
func (f *Fetcher) ForClient(client *store.Client) *Loader {
	return &Loader{Fetcher: f, loads: remotecache.ClientLoadGate(client, f.loads)}
}

// ForConfigured returns the loader for a jwks_uri the operator configured,
// such as a trusted issuer's. A URL taken from a client record goes through
// [Fetcher.ForClient].
func (f *Fetcher) ForConfigured() *Loader {
	return &Loader{Fetcher: f, loads: f.loads}
}

// SetAllowPrivate toggles the SSRF deny-list after construction. Pass true to
// permit JWKS hosts that resolve to loopback / link-local / RFC 1918 addresses,
// which is the posture an embedder needs when its RPs run inside the same
// private network as the OP. Cloud-metadata addresses remain rejected.
//
// The setter must run before the first fetch; once the lazy client is built the
// posture is captured and later changes are ignored.
func (f *Fetcher) SetAllowPrivate(b bool) {
	f.allowPrivate = b
}

// SetBaseTransport injects the [http.RoundTripper] described by
// [Config.BaseTransport] after construction. The same "before the first fetch"
// rule as [Fetcher.SetAllowPrivate] applies.
func (f *Fetcher) SetBaseTransport(rt http.RoundTripper) {
	f.baseTransport = rt
}

// CacheLen reports how many positive and negative entries the cache retains
// after pruning expired ones.
func (f *Fetcher) CacheLen() int {
	return f.cache.Len()
}

// Fetch returns the parsed keyset for jwksURI. A fresh cached entry answers
// without a round-trip; an expired one is revalidated conditionally when the
// upstream gave an ETag. Concurrent fetches for one URL collapse onto a single
// outbound request, so a peer replaying the same request cannot multiply
// outbound sockets, and a cached failure short-circuits for the negative TTL.
func (l *Loader) Fetch(ctx context.Context, jwksURI string) (*josev4.JSONWebKeySet, error) {
	return l.result(l.cache.LoadGated(ctx, l.loads, jwksURI, l.load(jwksURI)))
}

// FetchFresh forces a cache-bypassing refetch of jwksURI, for a caller holding
// a cached keyset that does not contain the key a signature names — the signal
// that the RP rotated. Unlike [Loader.Fetch] it does not short-circuit on a
// still-fresh entry; it goes to the network (conditionally, so an unchanged
// upstream still costs only a 304) and stores the result.
//
// Forced refetches are throttled per URL by [ForcedRefreshInterval]. When the
// throttle denies one, the cached keyset is returned unchanged and the caller's
// re-verification fails cleanly without a round-trip. Nothing cached means
// there is no entry to protect, so the throttle does not apply and the fetch
// proceeds.
func (l *Loader) FetchFresh(ctx context.Context, jwksURI string) (*josev4.JSONWebKeySet, error) {
	// The probe is non-destructive so an expired entry keeps its ETag, letting
	// the refresh below revalidate conditionally instead of re-downloading.
	if cached, ok := l.cache.PeekFresh(jwksURI); ok && cached != nil && !l.tryForced(jwksURI) {
		return cached.keys, nil
	}
	keys, err := l.cache.RefreshGated(ctx, l.loads, jwksURI, l.load(jwksURI))
	if errors.Is(err, ErrOverloaded) {
		// A forced refresh marker is an admission throttle, not a record of
		// successful work. Capacity pressure leaves the positive cache intact
		// and must release the marker so the next caller can retry immediately
		// once a URL-load slot is available.
		l.clearForced(jwksURI)
	}
	return l.result(keys, err)
}

// ErrKeySource reports a client that registered no key source, or both jwks
// and jwks_uri. Every surface refuses the pair rather than preferring one, so
// a client verifies, authenticates and receives encrypted responses from the
// same keys or from none.
var ErrKeySource = errors.New("rpjwks: client must register exactly one of jwks and jwks_uri")

// Resolve returns the keyset a client registered: the inline jwks, or the
// document at jwksURI through the cache. Anything but exactly one source
// surfaces [ErrKeySource], unwrapped by the fetch sentinel so a caller can map
// it onto its own "not configured" error.
func (l *Loader) Resolve(ctx context.Context, jwks []byte, jwksURI string) (*josev4.JSONWebKeySet, error) {
	return l.resolve(ctx, jwks, jwksURI, l.Fetch)
}

// ResolveFresh is [Loader.Resolve] with [Loader.FetchFresh] for a jwks_uri.
// An inline keyset cannot rotate out of band and is returned as parsed.
func (l *Loader) ResolveFresh(ctx context.Context, jwks []byte, jwksURI string) (*josev4.JSONWebKeySet, error) {
	return l.resolve(ctx, jwks, jwksURI, l.FetchFresh)
}

// CheckKeySource is the one jwks-vs-jwks_uri rule: it returns [ErrKeySource]
// unless exactly one of the two is set. A resolver that does not hold a
// [Fetcher] calls it before choosing a source itself.
func CheckKeySource(jwks []byte, jwksURI string) error {
	switch {
	case len(jwks) > 0 && jwksURI != "":
		return fmt.Errorf("%w: both are registered", ErrKeySource)
	case len(jwks) == 0 && jwksURI == "":
		return fmt.Errorf("%w: neither is registered", ErrKeySource)
	default:
		return nil
	}
}

// ErrSignatureInvalid reports that no candidate key verified a signature, the
// named kid was absent even after a rotation refetch, or the keyset was empty.
var ErrSignatureInvalid = errors.New("rpjwks: signature does not verify")

// ResolveForKID resolves the keyset a peer registered (inline jwks or
// jwksURI), verifies jws against it with [VerifySignature], and on a miss that
// key rotation could explain ([RefreshOnKIDMiss]) refetches fresh once and
// retries. It returns the verified payload. A resolution or refetch failure the
// caller should answer as retryable satisfies [IsKeySourceUnavailable]; every
// other failure wraps [ErrSignatureInvalid] or the fetch sentinel.
func (l *Loader) ResolveForKID(
	ctx context.Context,
	jwks []byte,
	jwksURI string,
	jws *josev4.JSONWebSignature,
) ([]byte, error) {
	keys, err := l.Resolve(ctx, jwks, jwksURI)
	if err != nil {
		return nil, err
	}
	payload, verifyErr := VerifySignature(jws, keys)
	if verifyErr == nil {
		return payload, nil
	}
	fresh, ok, err := RefreshOnKIDMiss(ctx, jws, keys, func(ctx context.Context) (*josev4.JSONWebKeySet, error) {
		return l.ResolveFresh(ctx, jwks, jwksURI)
	})
	if err != nil {
		if IsKeySourceUnavailable(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", verifyErr, err)
	}
	if !ok {
		return nil, verifyErr
	}
	return VerifySignature(jws, fresh)
}

// RefreshOnKIDMiss is the one rotation-recovery rule: it calls refetch and
// returns the fresh keyset, with true, only when the signature's kid is absent
// from tried ([KIDAbsent]) and the refetch produced a non-empty keyset that
// differs from tried. ok=false means rotation cannot explain the miss, so the
// caller rejects without a wasted retry. A refetch failure is returned as-is
// with ok=false; the caller decides whether it is a server-side fault.
func RefreshOnKIDMiss(
	ctx context.Context,
	jws *josev4.JSONWebSignature,
	tried *josev4.JSONWebKeySet,
	refetch func(context.Context) (*josev4.JSONWebKeySet, error),
) (*josev4.JSONWebKeySet, bool, error) {
	if !KIDAbsent(jws, tried) {
		return nil, false, nil
	}
	fresh, err := refetch(ctx)
	if err != nil {
		return nil, false, err
	}
	if fresh == nil || len(fresh.Keys) == 0 {
		return nil, false, nil
	}
	// An inline keyset, or a refetch the throttle answered from cache,
	// returns the keys just tried; re-trialling them would double the
	// per-request verification bound without any chance of success.
	if SameKeySet(fresh, tried) {
		return nil, false, nil
	}
	return fresh, true, nil
}

// KIDAbsent reports whether the signature's key id is missing from keys. A
// signature with no kid is treated as absent (a single-key rotation still
// warrants one refetch); an empty keyset is absent by definition.
func KIDAbsent(jws *josev4.JSONWebSignature, keys *josev4.JSONWebKeySet) bool {
	if len(jws.Signatures) == 0 {
		return false
	}
	kid := jws.Signatures[0].Header.KeyID
	if keys == nil || len(keys.Keys) == 0 || kid == "" {
		return true
	}
	return len(keys.Key(kid)) == 0
}

// SameKeySet reports whether a and b hold the same keys in the same order,
// compared by kid and RFC 7638 thumbprint. A key whose thumbprint cannot be
// computed makes the sets differ, so the caller falls back to a retry.
func SameKeySet(a, b *josev4.JSONWebKeySet) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || len(a.Keys) != len(b.Keys) {
		return false
	}
	for i := range a.Keys {
		if a.Keys[i].KeyID != b.Keys[i].KeyID {
			return false
		}
		ta, errA := a.Keys[i].Thumbprint(crypto.SHA256)
		tb, errB := b.Keys[i].Thumbprint(crypto.SHA256)
		if errA != nil || errB != nil || !bytes.Equal(ta, tb) {
			return false
		}
	}
	return true
}

// VerifySignature returns the verified payload on the first candidate key
// that validates jws, or an error wrapping [ErrSignatureInvalid].
//
// Candidate selection bounds the CPU a peer can force per request:
//   - A named kid (RFC 7515 §4.1.4) trials only keys bearing it; a named but
//     unknown kid matches nothing, so the caller's rotation refetch can retry.
//   - Trials are capped at [jose.MaxKidlessTrialKeys] whether or not a kid is
//     named, since nothing enforces kid uniqueness in a keyset.
//
// A key whose "use" is not a signature purpose, whose own "alg" names another
// algorithm, or whose shape fails [jose.AssertAlgKeyShape] for the declared alg, is skipped without counting
// against the cap, so a peer's key is held to the same floor as the OP's own.
func VerifySignature(jws *josev4.JSONWebSignature, keys *josev4.JSONWebKeySet) ([]byte, error) {
	if len(jws.Signatures) == 0 {
		return nil, fmt.Errorf("%w: no signatures", ErrSignatureInvalid)
	}
	if keys == nil {
		return nil, ErrSignatureInvalid
	}
	header := jws.Signatures[0].Header
	alg := header.Algorithm

	candidates := keys.Keys
	if header.KeyID != "" {
		candidates = keys.Key(header.KeyID)
	}
	trials := 0
	for i := range candidates {
		if !KeyVerifies(candidates[i], alg) {
			continue
		}
		payload, err := jws.Verify(candidates[i])
		if err == nil {
			return payload, nil
		}
		trials++
		if trials >= jose.MaxKidlessTrialKeys {
			break
		}
	}
	return nil, ErrSignatureInvalid
}

func (l *Loader) resolve(
	ctx context.Context,
	jwks []byte,
	jwksURI string,
	fetch func(context.Context, string) (*josev4.JSONWebKeySet, error),
) (*josev4.JSONWebKeySet, error) {
	if err := CheckKeySource(jwks, jwksURI); err != nil {
		return nil, err
	}
	if len(jwks) > 0 {
		return l.ParseKeySet(jwks)
	}
	return fetch(ctx, jwksURI)
}

// ParseKeySet decodes an inline keyset under this fetcher's error taxonomy, so
// a caller resolving both inline JWKs and a jwks_uri applies one member cap and
// one tolerance rule to both.
func (f *Fetcher) ParseKeySet(body []byte) (*josev4.JSONWebKeySet, error) {
	keys, err := parseKeySet(body, MaxKeys)
	if err != nil {
		return nil, f.wrap(err)
	}
	return keys, nil
}

// tryForced reports whether a forced refetch is permitted for url right now,
// recording the attempt when it returns true. It returns false while a previous
// forced refetch sits inside [ForcedRefreshInterval], so a burst of signatures
// bearing unknown key ids collapses to at most one outbound fetch per interval
// per URL.
func (f *Fetcher) tryForced(url string) bool {
	f.forcedMu.Lock()
	defer f.forcedMu.Unlock()
	if _, ok, _ := f.forced.Get(url); ok {
		return false
	}
	f.forced.Put(url, struct{}{})
	return true
}

func (f *Fetcher) clearForced(url string) {
	f.forcedMu.Lock()
	f.forced.Delete(url)
	f.forcedMu.Unlock()
}

// load returns the cache loader for jwksURI.
//
// The context arrives already detached from the caller that won the
// singleflight race — [remotecache] severs it so no single waiter's
// cancellation can abort a fetch every collapsed peer depends on. The bound the
// cache leaves to the loader is the [securefetch.Policy.Timeout] of the client.
func (f *Fetcher) load(jwksURI string) remotecache.TTLLoader[*entry] {
	return func(ctx context.Context, stale *entry, hasStale bool) (*entry, time.Duration, error) {
		if !hasStale {
			stale = nil
		}
		return f.doFetch(ctx, jwksURI, stale)
	}
}

// doFetch performs the HTTP round-trip and the response post-processing.
//
// The conditional-GET branch precludes the canonical [securefetch.Client.Get]
// helper, which rejects a 304 as an unexpected status. The request is built
// through [securefetch.Client.NewRequest] (which runs the URL-time gate) and
// dispatched via [securefetch.Client.DoRaw] (which goes through the dial-time
// gate but skips the response gates), and the status / content-type / body-cap
// checks are applied here so the 304 branch can short-circuit before the body
// read.
func (f *Fetcher) doFetch(ctx context.Context, jwksURI string, cached *entry) (*entry, time.Duration, error) {
	entry, ttl, err := f.fetchOnce(ctx, jwksURI, cached)
	if netsec.LogDenyListed(ctx, f.logger, "jwks_uri", "", err) {
		// The cache answers later callers with this error too.
		err = audit.Logged(err, audit.LevelWarn)
	}
	return entry, ttl, err
}

// fetchOnce is the round-trip [Fetcher.doFetch] wraps with refusal logging.
func (f *Fetcher) fetchOnce(ctx context.Context, jwksURI string, cached *entry) (*entry, time.Duration, error) {
	req, err := f.secureClient().NewRequest(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if cached != nil && cached.etag != "" {
		req.Header.Set("If-None-Match", cached.etag)
	}
	resp, err := f.secureClient().DoRaw(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if cached != nil && resp.StatusCode == http.StatusNotModified {
		// The cached keyset is still authoritative; renew its freshness
		// without re-parsing.
		return cached, ttlFromResponse(resp, f.ttl), nil
	}
	if resp.StatusCode/100 != 2 {
		securefetch.DrainErrorBody(resp.Body)
		return nil, 0, fmt.Errorf("%w: %d", securefetch.ErrUnexpectedStatus, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !securefetch.ContentTypeAllowed(ct, jwksContentTypes) {
		return nil, 0, fmt.Errorf("content-type %q is not JSON", ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBody+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read body: %w", err)
	}
	if int64(len(body)) > f.maxBody {
		return nil, 0, fmt.Errorf("body exceeds %d bytes", f.maxBody)
	}
	keys, err := parseKeySet(body, MaxKeys)
	if err != nil {
		return nil, 0, err
	}
	return &entry{keys: keys, etag: resp.Header.Get("ETag")}, ttlFromResponse(resp, f.ttl), nil
}

// fetchFailure marks an error of a remote fetch, whichever sentinel the view
// of the fetcher gave it.
type fetchFailure struct{ error }

func (e *fetchFailure) Unwrap() error { return e.error }

// IsFetchFailure reports whether err comes from fetching a jwks_uri, and not
// from keys that are missing, malformed or do not verify.
func IsFetchFailure(err error) bool {
	var failure *fetchFailure
	return errors.As(err, &failure)
}

// result maps a cache outcome onto the caller's keyset / sentinel contract.
func (f *Fetcher) result(e *entry, err error) (*josev4.JSONWebKeySet, error) {
	if err != nil {
		return nil, &fetchFailure{f.wrap(err)}
	}
	if e == nil {
		return nil, &fetchFailure{f.wrap(errNoKeySet)}
	}
	return e.keys, nil
}

// wrap attaches the caller's sentinel to err. An error that already carries the
// sentinel — a negative-cache hit replayed to a second caller — passes through
// unchanged rather than accumulating a prefix per replay.
//
// Saturation and a panic of the embedder's transport surface as a
// [TransientError]: both are faults on this side, not a verdict on the peer.
func (f *Fetcher) wrap(err error) error {
	switch {
	case errors.Is(err, ErrOverloaded):
		err = &TransientError{Cause: ErrOverloaded}
	case errors.Is(err, panicsafe.ErrPanic):
		err = &TransientError{Cause: err}
	}
	if errors.Is(err, f.fetchErr) {
		return err
	}
	return fmt.Errorf("%w: %w", f.fetchErr, err)
}

// secureClient returns the lazily-constructed SSRF-hardened client. The lazy
// construction is what lets [Fetcher.SetAllowPrivate] and
// [Fetcher.SetBaseTransport] run after [New] without rebuilding the transport
// mid-fetch.
func (f *Fetcher) secureClient() *securefetch.Client {
	f.clientOnce.Do(func() {
		f.client = securefetch.NewClient(securefetch.Policy{
			AllowPrivateNetwork: f.allowPrivate,
			AllowedSchemes:      securefetch.Schemes(f.allowPrivate),
			OptIn:               f.optIn,
			MaxBodyBytes:        f.maxBody,
			Timeout:             f.timeout,
			BaseTransport:       f.baseTransport,
			AcceptContentTypes:  jwksContentTypes,
		})
	})
	return f.client
}
