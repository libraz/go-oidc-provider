package sector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/jsontext"
	"github.com/libraz/go-oidc-provider/internal/netsec"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/securefetch"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

// Default knobs for the sector_identifier_uri fetcher. The values
// match the OIDC Core 1.0 §5 informative posture (small JSON document,
// no streaming) and the in-tree SSRF defenses applied to the JAR /
// JWKS fetchers; embedders that need different shapes wire explicit
// overrides through [Option].
const (
	// defaultTimeout caps the total time spent fetching a sector
	// document, including connect, TLS, and body read. Five seconds
	// matches the JAR / JWKS fetcher budget so the three SSRF gates
	// share a single operator expectation.
	defaultTimeout = securefetch.DefaultTimeout

	// defaultMaxBody caps the body size at 64 KiB. A real
	// sector_identifier document lists a handful of redirect URIs,
	// so 64 KiB is two orders of magnitude over the realistic upper
	// bound while bounding memory use against a malicious peer.
	defaultMaxBody = securefetch.DefaultMaxBody

	// jsonContentType is the only Content-Type the resolver accepts.
	// Sector documents are pure JSON arrays per OIDC Core 1.0 §5;
	// peers that emit application/octet-stream or text/html are
	// almost always misconfigured (CDN error pages, captive portal).
	jsonContentType = "application/json"

	defaultCacheMaxEntries = remotecache.DefaultMaxEntries
	defaultNegativeTTL     = remotecache.DefaultNegativeTTL
)

// Sentinel errors. Each error wraps [ErrSectorFetch] so callers can
// distinguish the family with [errors.Is] while still inspecting the
// specific cause via [errors.As].
var (
	// ErrSectorFetch is the family root the resolver returns from
	// every failure path. Callers that only care "did the fetch
	// succeed" check errors.Is(err, ErrSectorFetch).
	ErrSectorFetch = errors.New("sector: fetch failed")

	// ErrSectorPrivateAddress signals the URL or its DNS resolution
	// pointed at a deny-listed host (loopback / link-local / RFC 1918
	// / IPv6 ULA). Embedders fronting RPs through private DNS opt
	// out via [Option.AllowPrivateNetwork].
	ErrSectorPrivateAddress = errors.New("sector: host resolves to a private address")

	// ErrSectorRedirectFollowed signals an upstream that responded
	// with a 3xx. The resolver refuses redirects so an attacker who
	// controls a public DNS entry cannot use it to pivot onto a
	// private destination.
	ErrSectorRedirectFollowed = errors.New("sector: refused to follow redirect")

	// ErrSectorContentChanged signals that a just-expired cache entry's
	// SHA-256 hash differs from the freshly fetched document, so this
	// one Resolve call fails rather than silently switching to
	// unverified content. The mismatch itself is not cached (see
	// [New]'s ShouldCacheError), and the expired entry is already gone
	// by the time the fetch runs, so the very next Resolve call has no
	// stale entry to compare against and adopts the new content — a
	// legitimate RP rotation recovers on the next request with no
	// operator action.
	ErrSectorContentChanged = errors.New("sector: document hash differs from cached value")

	// ErrSectorRedirectMissing signals one or more of the client's
	// registered redirect_uris were absent from the sector document
	// per OIDC Core 1.0 §5.
	ErrSectorRedirectMissing = errors.New("sector: client redirect_uri not listed in sector document")

	// ErrSectorMalformed signals the body was not a JSON array of
	// strings.
	ErrSectorMalformed = errors.New("sector: document is not a JSON array of strings")
)

// Option configures a [Resolver]. Options compose: the order in which
// they appear in the [New] call determines apply order; later options
// override earlier ones for the same field.
type Option func(*resolverConfig)

type resolverConfig struct {
	clock              timex.Clock
	httpClient         *http.Client
	timeout            time.Duration
	maxBody            int64
	ttl                time.Duration
	negativeTTL        time.Duration
	cacheMaxEntries    int
	loads              remotecache.LoadGate
	logger             *slog.Logger
	allowPrivate       bool
	optIn              string
	resolverLookupHook func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// WithClock injects the wall clock the cache TTL is measured against.
// A nil clock leaves the resolver on [timex.SystemClock]; tests pass
// a fake clock to exercise expiry deterministically.
func WithClock(c timex.Clock) Option {
	return func(cfg *resolverConfig) { cfg.clock = c }
}

// WithHTTPClient overrides the [*http.Client] the resolver uses. The
// supplied client's transport is left untouched, but the resolver
// installs its own CheckRedirect hook so an embedder-supplied client
// cannot accidentally re-enable redirect following.
//
// The default client is constructed lazily with the timeout and
// CheckRedirect posture documented on the package; embedders only
// need this option for tests that swap in an httptest.Server transport.
func WithHTTPClient(c *http.Client) Option {
	return func(cfg *resolverConfig) { cfg.httpClient = c }
}

// WithTimeout overrides the per-fetch budget. Zero or negative leaves
// the default [defaultTimeout] in place.
func WithTimeout(d time.Duration) Option {
	return func(cfg *resolverConfig) {
		if d > 0 {
			cfg.timeout = d
		}
	}
}

// WithMaxBody overrides the body cap. Zero or negative leaves the
// default [defaultMaxBody] in place. Embedders SHOULD NOT raise the
// cap above 1 MiB without an explicit threat-model justification — a
// large sector document is almost always a misconfiguration.
func WithMaxBody(n int64) Option {
	return func(cfg *resolverConfig) {
		if n > 0 {
			cfg.maxBody = n
		}
	}
}

// WithTTL overrides the cache TTL. Zero or negative leaves the
// default [timex.SectorURICacheTTLDefault] in place.
func WithTTL(d time.Duration) Option {
	return func(cfg *resolverConfig) {
		if d > 0 {
			cfg.ttl = d
		}
	}
}

// WithNegativeCacheTTL overrides how long an upstream fetch or parse failure
// is cached. Zero or negative leaves the short production default in place.
func WithNegativeCacheTTL(d time.Duration) Option {
	return func(cfg *resolverConfig) {
		if d > 0 {
			cfg.negativeTTL = d
		}
	}
}

// WithCacheMaxEntries overrides the combined positive/negative URL entry
// budget. Zero or negative leaves the bounded production default in place and
// can never disable eviction.
func WithCacheMaxEntries(n int) Option {
	return func(cfg *resolverConfig) {
		if n > 0 {
			cfg.cacheMaxEntries = n
		}
	}
}

// WithLogger sets the logger that receives one line per fetch that panics.
// The default discards it.
func WithLogger(l *slog.Logger) Option {
	return func(cfg *resolverConfig) { cfg.logger = l }
}

// WithLoadGate sets the budget fetches draw on. The default is the
// process-wide one, [remotecache.DefaultMaxInflight] wide.
func WithLoadGate(gate remotecache.LoadGate) Option {
	return func(cfg *resolverConfig) { cfg.loads = gate }
}

// AllowPrivateNetwork lifts the SSRF deny-list. Embedders fronting
// their RPs through private DNS use the option to keep the same
// fetcher across deployments; the matching production path leaves
// the gate engaged so an attacker-controlled sector_identifier_uri
// cannot pivot onto an internal service.
func AllowPrivateNetwork() Option {
	return func(cfg *resolverConfig) { cfg.allowPrivate = true }
}

// WithOptIn spells the public option that enables [AllowPrivateNetwork];
// a deny-list refusal names it so the operator knows what to set.
func WithOptIn(name string) Option {
	return func(cfg *resolverConfig) { cfg.optIn = name }
}

// withResolverLookupHook injects a custom DNS resolution function.
// Unexported because production callers always go through
// [net.DefaultResolver]; the hook exists so tests can simulate
// "public hostname that resolves to a private address" without
// wiring a real DNS server.
func withResolverLookupHook(fn func(ctx context.Context, host string) ([]net.IPAddr, error)) Option {
	return func(cfg *resolverConfig) { cfg.resolverLookupHook = fn }
}

// Resolver fetches and validates sector_identifier_uri documents. The
// type is safe for concurrent use; cache state serialises through the shared
// bounded cache and same-URL misses collapse through singleflight.
type Resolver struct {
	cfg    resolverConfig
	cache  *remotecache.Cache[*cacheEntry]
	client *securefetch.Client
	loads  remotecache.LoadGate
}

// New returns a [Resolver] configured by the supplied options. The
// returned value is ready for concurrent use; embedders typically
// share a single Resolver across all goroutines that touch the
// dynamic-registration endpoint.
func New(opts ...Option) *Resolver {
	cfg := resolverConfig{
		clock:           timex.SystemClock,
		timeout:         defaultTimeout,
		maxBody:         defaultMaxBody,
		ttl:             timex.SectorURICacheTTLDefault,
		negativeTTL:     defaultNegativeTTL,
		cacheMaxEntries: defaultCacheMaxEntries,
		loads:           remotecache.SharedLoadGate(remotecache.DefaultMaxInflight),
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	cfg.clock = timex.OrSystem(cfg.clock)
	policy := securefetch.Policy{
		AllowPrivateNetwork: cfg.allowPrivate,
		OptIn:               cfg.optIn,
		AllowedSchemes:      []string{"https"},
		MaxBodyBytes:        cfg.maxBody,
		AcceptContentTypes:  []string{jsonContentType},
		Timeout:             cfg.timeout,
		LookupHook:          cfg.resolverLookupHook,
		CheckRedirect:       refuseRedirect,
	}
	if cfg.httpClient != nil {
		policy = policy.WithHTTPClientForTest(cfg.httpClient)
	}
	return &Resolver{
		cfg: cfg,
		cache: remotecache.New[*cacheEntry](remotecache.Config{
			Clock:       cfg.clock,
			TTL:         cfg.ttl,
			NegativeTTL: cfg.negativeTTL,
			MaxEntries:  cfg.cacheMaxEntries,
			Logger:      cfg.logger,
			ShouldCacheError: func(err error) bool {
				return !errors.Is(err, ErrSectorContentChanged) && !errors.Is(err, remotecache.ErrOverloaded)
			},
		}),
		client: securefetch.NewClient(policy),
		loads:  cfg.loads,
	}
}

// Resolve fetches sector_identifier_uri (or returns the cached entry
// when fresh), confirms every entry in registeredRedirectURIs appears
// in the upstream document, and returns the canonical sector host
// (the lower-cased URL host, used as the per-RP scope of the
// pairwise hash).
//
// The function is the only public entry point because every
// validation rule the dynamic registration endpoint applies — SSRF
// gate, body cap, content-type, JSON shape, redirect_uri subset,
// hash stability — composes here. Splitting "fetch" from "verify"
// in the public surface would let a future caller skip the subset
// check and admit a sector the RP does not control.
//
// Returned errors wrap [ErrSectorFetch]; specific failure modes are
// reachable via [errors.Is] against the package sentinels.
func (r *Resolver) Resolve(ctx context.Context, sectorIdentifierURI string, registeredRedirectURIs []string) (string, error) {
	host, err := sectorHost(sectorIdentifierURI)
	if err != nil {
		return "", err
	}
	registered := canonicaliseURIs(registeredRedirectURIs)
	entry, err := r.cache.Load(ctx, sectorIdentifierURI, func(ctx context.Context, stale *cacheEntry, hasStale bool) (*cacheEntry, error) {
		entry, fetchErr := r.doFetch(ctx, sectorIdentifierURI)
		if fetchErr != nil {
			return nil, fetchErr
		}
		if hasStale && stale.hash != entry.hash {
			// The expired entry was already physically removed by the bounded
			// cache. Do not negative-cache this signal: the next Resolve must
			// be able to accept a legitimate stable rotation immediately.
			return nil, fmt.Errorf("%w: %w", ErrSectorFetch, ErrSectorContentChanged)
		}
		return entry, nil
	})
	if err != nil {
		return "", err
	}
	if verifySubset(entry.uris, registered) != nil {
		// The RP may have listed the URI after the document was cached.
		if entry, err = r.refresh(ctx, sectorIdentifierURI, entry); err != nil {
			return "", err
		}
	}
	if err := verifySubset(entry.uris, registered); err != nil {
		return "", err
	}
	return host, nil
}

// refresh re-reads a cached document that did not cover a registration, at
// most once per negative-cache interval so a registrant naming unlisted
// URIs cannot make the OP fetch on every request. Within the interval it
// returns cached unchanged.
func (r *Resolver) refresh(ctx context.Context, sectorIdentifierURI string, cached *cacheEntry) (*cacheEntry, error) {
	if r.cfg.clock.Now().UnixNano() < cached.refreshAfter.Load() {
		return cached, nil
	}
	return r.cache.RefreshTTL(ctx, sectorIdentifierURI, func(ctx context.Context, _ *cacheEntry, _ bool) (*cacheEntry, time.Duration, error) {
		entry, err := r.doFetch(ctx, sectorIdentifierURI)
		if err != nil {
			cached.refreshAfter.Store(r.nextRefresh())
			return nil, 0, err
		}
		return entry, 0, nil
	})
}

func (r *Resolver) nextRefresh() int64 {
	return r.cfg.clock.Now().Add(r.cfg.negativeTTL).UnixNano()
}

// doFetch performs the HTTP round trip and JSON parse. The function
// is unexported because Resolve's bookkeeping (cache lookup, subset
// check, hash compare) only makes sense as a unit; exposing the raw
// fetch would let a future caller skip the cache-poisoning gate.
//
// Status, Content-Type, body cap, and SSRF gates are applied by the
// shared [*securefetch.Client]; this function only adds the JSON
// parse and the canonicalisation / hashing of the resulting URI list. It
// runs, DNS lookups included, under the process-wide URL-load gate.
func (r *Resolver) doFetch(ctx context.Context, sectorIdentifierURI string) (*cacheEntry, error) {
	release, err := r.loads.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSectorFetch, err)
	}
	defer release()
	req, err := r.client.NewRequest(ctx, http.MethodGet, sectorIdentifierURI, nil)
	if err != nil {
		return nil, classifyFetchError(err)
	}
	req.Header.Set("Accept", jsonContentType)
	body, _, err := r.client.Do(req) //nolint:bodyclose // securefetch.Do drains and closes the body internally.
	if err != nil {
		return nil, classifyFetchError(err)
	}
	uris, err := parseSectorDocument(body)
	if err != nil {
		return nil, err
	}
	canon := canonicaliseURIs(uris)
	entry := &cacheEntry{uris: canon, hash: hashURIs(canon)}
	entry.refreshAfter.Store(r.nextRefresh())
	return entry, nil
}

// sectorHost returns the lower-cased host of the sector URI. The address
// itself is checked by the fetch, at request-build time and again at dial
// time.
func sectorHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: parse url: %w", ErrSectorFetch, err)
	}
	return strings.ToLower(u.Hostname()), nil
}

// classifyNetsecError maps a [netsec] sentinel onto the sector-package
// taxonomy. Loopback / RFC 1918 / cloud-metadata rejections collapse
// onto [ErrSectorPrivateAddress] so callers can keep their existing
// [errors.Is] branch; everything else flows through [ErrSectorFetch]
// so the family root still matches.
func classifyNetsecError(err error) error {
	if netsec.IsDenyListed(err) {
		return fmt.Errorf("%w: %w (%w)", ErrSectorFetch, ErrSectorPrivateAddress, err)
	}
	return fmt.Errorf("%w: %w", ErrSectorFetch, err)
}

// classifyFetchError maps an error returned from the
// [*securefetch.Client] (transport failure, status / content-type
// rejection, refused redirect) onto the sector taxonomy. The mapping
// preserves the historical errors.Is matrix the resolver tests pin:
// a refused redirect surfaces as [ErrSectorRedirectFollowed]; an
// SSRF rejection flowing through the gate at request-build time
// reuses [classifyNetsecError]; everything else falls through to
// [ErrSectorFetch].
func classifyFetchError(err error) error {
	if errors.Is(err, ErrSectorRedirectFollowed) {
		return err
	}
	if netsec.IsRequestRefusal(err) {
		return classifyNetsecError(err)
	}
	return fmt.Errorf("%w: %w", ErrSectorFetch, err)
}

// refuseRedirect is the [http.Client.CheckRedirect] hook installed on
// every fetcher. The OIDC Core 1.0 §5 sector document is fetched
// against a public, RP-controlled URL; an upstream redirect almost
// always signals one of two failure modes — a misconfigured CDN, or
// an attempt to pivot the OP onto a different host whose SSRF
// disposition was not validated. Both are refused.
func refuseRedirect(*http.Request, []*http.Request) error {
	return fmt.Errorf("%w: %w", ErrSectorFetch, ErrSectorRedirectFollowed)
}

// parseSectorDocument decodes body into the OIDC Core 1.0 §5 array
// shape. Empty arrays are accepted at this layer — they are
// syntactically valid; the redirect-subset check at the call site
// catches the semantic problem.
func parseSectorDocument(body []byte) ([]string, error) {
	if len(body) == 0 {
		return nil, fmt.Errorf("%w: %w (empty body)", ErrSectorFetch, ErrSectorMalformed)
	}
	if !jsontext.IsUnicode(body) {
		return nil, fmt.Errorf("%w: %w (a string is not Unicode)", ErrSectorFetch, ErrSectorMalformed)
	}
	var uris []string
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&uris); err != nil {
		return nil, fmt.Errorf("%w: %w (%w)", ErrSectorFetch, ErrSectorMalformed, err)
	}
	// OIDC Core 1.0 §5 defines the sector document as exactly one JSON
	// array, so anything but whitespace after it (a second value, a stray
	// `]`, non-JSON garbage) makes the document malformed even though the
	// array itself decoded cleanly.
	if !httpx.AtEOF(dec) {
		return nil, fmt.Errorf("%w: %w (trailing data after JSON array)", ErrSectorFetch, ErrSectorMalformed)
	}
	return uris, nil
}

// canonicaliseURIs returns a sorted, lower-case-host copy of uris so
// hash and subset comparisons are independent of source ordering or
// case. The function is conservative: it leaves path / query / scheme
// alone so a strict "must match exactly" rule downstream still
// catches typos in the path component.
func canonicaliseURIs(uris []string) []string {
	if len(uris) == 0 {
		return nil
	}
	out := make([]string, 0, len(uris))
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			out = append(out, raw)
			continue
		}
		u.Host = strings.ToLower(u.Host)
		out = append(out, u.String())
	}
	sort.Strings(out)
	return out
}

// hashURIs returns the SHA-256 hex of an already canonical URI list (see
// [canonicaliseURIs]). The hex form keeps the value safe to log without
// disclosing the cache key, and lets a debugger compare two stored
// hashes by eye.
func hashURIs(canon []string) string {
	h := sha256.New()
	for _, raw := range canon {
		_, _ = h.Write([]byte(raw))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// verifySubset confirms every entry in registered appears in
// upstream. The comparison is exact-string after canonicalisation;
// case differences in the host are absorbed by canonicaliseURIs but
// path differences ("/cb" vs "/cb/") are intentionally distinct
// because OAuth 2.0 redirect_uri matching is byte-exact.
func verifySubset(upstream, registered []string) error {
	// A registration with no redirect URIs holds vacuously.
	if oidcscope.Subset(registered, upstream) {
		return nil
	}
	missing := slices.IndexFunc(registered, func(want string) bool { return !slices.Contains(upstream, want) })
	return fmt.Errorf("%w: %w (%q)", ErrSectorFetch, ErrSectorRedirectMissing, registered[missing])
}

type cacheEntry struct {
	uris []string
	hash string
	// refreshAfter is the Unix nanosecond before which a registration the
	// document does not cover fails without another fetch.
	refreshAfter atomic.Int64
}
