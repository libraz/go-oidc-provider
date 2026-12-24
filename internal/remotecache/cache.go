// Package remotecache provides the bounded in-process cache primitive used by
// remote, client-controlled URL resolvers. Protocol-specific fetch and
// validation stay at the call site; this package owns only TTL/LRU accounting,
// expired-entry removal, per-key singleflight, short negative caching, and the
// forced-refresh entry point a protocol layer needs when the cached value is
// fresh but demonstrably out of date. A loader that panics fails its load like
// one that returns an error: singleflight would re-raise the panic on a
// goroutine no caller can recover, and end the process.
package remotecache

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

const (
	// DefaultMaxEntries bounds URL cardinality when a caller does not provide
	// an explicit deployment budget.
	DefaultMaxEntries = 256

	// DefaultNegativeTTL collapses bursts against a failing upstream without
	// delaying recovery for more than a few seconds.
	DefaultNegativeTTL = 5 * time.Second

	// DefaultTTL is the positive-entry lifetime when the configuration names
	// none.
	DefaultTTL = 5 * time.Minute

	// refreshFlightSuffix separates a forced refresh's singleflight key from
	// the plain load's. The NUL byte cannot occur in a URL, so no key can
	// collide with another key's refresh flight.
	refreshFlightSuffix = "\x00refresh"
)

var errUnexpectedResult = errors.New("remotecache: singleflight returned an unexpected result")

// Config defines one cache's resource budget. Zero and negative values select
// safe defaults; they never disable the bound or expiry.
type Config struct {
	Clock       timex.Clock
	TTL         time.Duration
	NegativeTTL time.Duration
	MaxEntries  int

	// ShouldCacheError may exclude protocol signals that should be observable
	// once but retried immediately. nil caches every non-context loader error.
	ShouldCacheError func(error) bool

	// NegativeOnly keeps successful loads out of the cache: concurrent
	// callers still share one load, but only failures are remembered. It is
	// for documents that must be read fresh on every use yet whose failing
	// URL must not be re-fetched on every inbound request.
	NegativeOnly bool

	// Logger receives one line per loader that panics. nil discards it.
	Logger *slog.Logger
}

// Loader fetches a value for key. When an expired positive entry existed,
// stale and hasStale let the protocol layer perform change detection without
// retaining the expired entry in the cache map.
type Loader[V any] func(ctx context.Context, stale V, hasStale bool) (V, error)

// TTLLoader is a [Loader] whose upstream advertises its own freshness lifetime
// (an HTTP Cache-Control max-age, say). A non-positive TTL selects the cache's
// configured [Config.TTL], so a loader that has nothing to advertise simply
// returns zero. An upstream hint may only shorten an entry's life: a TTL longer
// than [Config.TTL] is clamped to it, so a remote document cannot extend its own
// residence in the cache.
type TTLLoader[V any] func(ctx context.Context, stale V, hasStale bool) (V, time.Duration, error)

// Cache is a concurrency-safe, size-bounded TTL/LRU cache. Positive and
// negative entries share one cardinality budget.
type Cache[V any] struct {
	mu      sync.Mutex
	entries map[string]*entry[V]
	lru     *list.List
	clock   timex.Clock

	ttl              time.Duration
	negativeTTL      time.Duration
	maxEntries       int
	shouldCacheError func(error) bool
	negativeOnly     bool
	logger           *slog.Logger
	flight           singleflight.Group

	// stores counts the values stored, to order them against load starts.
	stores uint64
}

type entry[V any] struct {
	key      string
	value    V
	err      error
	negative bool
	hasStale bool
	expiry   time.Time
	stored   uint64
	element  *list.Element
}

type loadResult[V any] struct {
	value V
	err   error
}

type probeResult[V any] struct {
	value V
	err   error
	ok    bool
}

type staleResult[V any] struct {
	value V
	ok    bool
}

// New returns a ready-to-use cache. The zero Config uses bounded production
// defaults.
func New[V any](cfg Config) *Cache[V] {
	cfg.Clock = timex.OrSystem(cfg.Clock)
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.NegativeTTL <= 0 {
		cfg.NegativeTTL = DefaultNegativeTTL
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxEntries
	}
	return &Cache[V]{
		entries:          make(map[string]*entry[V]),
		lru:              list.New(),
		clock:            cfg.Clock,
		ttl:              cfg.TTL,
		negativeTTL:      cfg.NegativeTTL,
		maxEntries:       cfg.MaxEntries,
		shouldCacheError: cfg.ShouldCacheError,
		negativeOnly:     cfg.NegativeOnly,
		logger:           cfg.Logger,
	}
}

// Load returns a fresh cached value or invokes loader. Concurrent misses for
// the same key share one loader call. Entries stored through Load expire after
// the configured [Config.TTL].
func (c *Cache[V]) Load(ctx context.Context, key string, loader Loader[V]) (V, error) {
	return c.LoadTTL(ctx, key, func(ctx context.Context, stale V, hasStale bool) (V, time.Duration, error) {
		value, err := loader(ctx, stale, hasStale)
		return value, 0, err
	})
}

// LoadTTL is [Cache.Load] for an upstream that advertises its own freshness
// lifetime; the loader's TTL replaces [Config.TTL] for the entry it produces,
// up to [Config.TTL] itself (see [TTLLoader]).
func (c *Cache[V]) LoadTTL(ctx context.Context, key string, loader TTLLoader[V]) (V, error) {
	return c.loadTTL(ctx, key, key, loader)
}

// LoadGated is [Cache.LoadTTL] with every loader call holding a slot of
// gate; a saturated gate surfaces [ErrOverloaded] without calling loader.
// Only callers of one budget collapse onto one load, so a caller is never
// refused or held up by a load of another budget.
func (c *Cache[V]) LoadGated(ctx context.Context, gate LoadGate, key string, loader TTLLoader[V]) (V, error) {
	return c.loadTTL(ctx, key, gatedFlight(gate, key), gated(gate, loader))
}

func (c *Cache[V]) loadTTL(ctx context.Context, key, flight string, loader TTLLoader[V]) (V, error) {
	if cached := c.getFresh(key); cached.ok {
		return cached.value, cached.err
	}

	loadCtx := detach(ctx)
	return c.await(ctx, c.fly(loadCtx, flight, func() loadResult[V] {
		// Re-check inside the singleflight so a concurrent winner that
		// completed between the probe above and the call here does not force a
		// redundant load.
		if cached := c.getFresh(key); cached.ok {
			return loadResult[V]{value: cached.value, err: cached.err}
		}
		stale := c.removeExpired(key)
		began := c.storeMark()
		value, ttl, err := c.run(loadCtx, loader, stale)
		if err != nil {
			if c.cacheableError(err) {
				c.putNegative(key, err, stale.value, stale.ok, began)
			}
			return loadResult[V]{err: err}
		}
		c.putPositive(key, value, ttl, began)
		return loadResult[V]{value: value}
	}))
}

// RefreshTTL invokes loader even when a fresh entry exists, so a protocol layer
// can recover from an upstream rotation it can already prove happened (a
// signature naming a key id the cached value does not contain) without waiting
// out the TTL. The currently stored value is handed to the loader for change
// detection.
//
// A failed refresh leaves an existing value in place instead of replacing it
// with a negative entry. The refresh is triggered by an unrecognised identifier,
// which any peer can supply at will; caching the failure would let that peer
// discard a value the cache holds and is still serving correctly. Only a key
// that holds no usable value takes a negative entry, which is the same outcome
// a plain [Cache.LoadTTL] would have produced there.
//
// The refresh runs under its own singleflight key so it never collapses onto a
// concurrent [Cache.LoadTTL], whose inner re-check would hand back the very
// entry the refresh exists to replace.
func (c *Cache[V]) RefreshTTL(ctx context.Context, key string, loader TTLLoader[V]) (V, error) {
	return c.refreshTTL(ctx, key, key, loader)
}

// RefreshGated is [Cache.RefreshTTL] under gate, as [Cache.LoadGated] is
// [Cache.LoadTTL].
func (c *Cache[V]) RefreshGated(ctx context.Context, gate LoadGate, key string, loader TTLLoader[V]) (V, error) {
	return c.refreshTTL(ctx, key, gatedFlight(gate, key), gated(gate, loader))
}

// gatedFlight is the singleflight key of a load under gate. The NUL byte
// cannot occur in a URL, so no other key collides with it.
func gatedFlight(gate LoadGate, key string) string { return key + "\x00" + gate.lane() }

// gated wraps loader so each call holds a slot of gate.
func gated[V any](gate LoadGate, loader TTLLoader[V]) TTLLoader[V] {
	return func(ctx context.Context, stale V, hasStale bool) (V, time.Duration, error) {
		release, err := gate.Acquire(ctx)
		if err != nil {
			var zero V
			return zero, 0, err
		}
		defer release()
		return loader(ctx, stale, hasStale)
	}
}

func (c *Cache[V]) refreshTTL(ctx context.Context, key, flight string, loader TTLLoader[V]) (V, error) {
	loadCtx := detach(ctx)
	return c.await(ctx, c.fly(loadCtx, flight+refreshFlightSuffix, func() loadResult[V] {
		current := c.peek(key)
		began := c.storeMark()
		value, ttl, err := c.run(loadCtx, loader, current)
		if err != nil {
			if !current.ok && c.cacheableError(err) {
				var zero V
				c.putNegative(key, err, zero, false, began)
			}
			return loadResult[V]{err: err}
		}
		c.putPositive(key, value, ttl, began)
		return loadResult[V]{value: value}
	}))
}

// fly starts load as the flight of key, or joins the one under way. The whole
// flight is contained, since the clock is the embedder's too.
func (c *Cache[V]) fly(ctx context.Context, key string, load func() loadResult[V]) <-chan singleflight.Result {
	return c.flight.DoChan(key, func() (any, error) {
		var result loadResult[V]
		err := panicsafe.Do(ctx, c.logger, "remote document: load", func() error {
			result = load()
			return nil
		})
		return result, err
	})
}

// run calls loader and gives its panic as an error, which is cached like one.
func (c *Cache[V]) run(ctx context.Context, loader TTLLoader[V], stale staleResult[V]) (value V, ttl time.Duration, err error) {
	err = panicsafe.Do(ctx, c.logger, "remote document: fetch", func() (err error) {
		value, ttl, err = loader(ctx, stale.value, stale.ok)
		return err
	})
	return value, ttl, err
}

// detach severs a loader's context from the caller that happened to win the
// singleflight race, keeping its values (log and trace correlation, request
// identifiers) but dropping its cancellation and deadline.
//
// The winner's context is not the loader's to obey. One flight serves every
// caller collapsed onto the key, and which of them became the winner is a race
// none of them can see — so honouring its cancellation would let a single peer
// that hangs up abort a fetch every other waiter is blocked on, and on an
// endpoint an unauthenticated peer can drive, do it on demand until the key
// never resolves. [Cache.await] already promises the other half of this ("the
// loader keeps running and its result lands in the cache for the next caller");
// that promise is only true if the loader outlives the abandoning caller.
//
// Detaching here rather than in each loader makes the guarantee structural: a
// loader added later inherits it instead of having to remember it. Bounding the
// work stays with the loader, which is the only layer that knows what its
// upstream costs — every current one carries its own request timeout.
func detach(ctx context.Context) context.Context {
	return context.WithoutCancel(ctx) //nolint:forbidigo // a fetch into memory owes nobody a write, so a shutdown need not wait for it; the loader's client bounds it.
}

// await blocks on a singleflight result while still honouring the caller's
// context. A caller that gives up abandons only its own wait: the loader keeps
// running and its result lands in the cache for the next caller, so a peer that
// hangs up mid-load neither stalls nor poisons the key for everyone collapsed
// onto the same flight. The channel singleflight returns is buffered, so the
// abandoned send does not leak a goroutine.
func (c *Cache[V]) await(ctx context.Context, ch <-chan singleflight.Result) (V, error) {
	var zero V
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case raw := <-ch:
		if raw.Err != nil {
			return zero, raw.Err
		}
		result, ok := raw.Val.(loadResult[V])
		if !ok {
			return zero, errUnexpectedResult
		}
		return result.value, result.err
	}
}

// Get returns a fresh positive value. Negative entries return their cached
// error; expired entries are physically removed.
func (c *Cache[V]) Get(key string) (V, bool, error) {
	if cached := c.getFresh(key); cached.ok {
		return cached.value, true, cached.err
	}
	c.removeExpired(key)
	var zero V
	return zero, false, nil
}

// PeekFresh returns the value stored under key when it is a positive entry
// still inside its TTL. Unlike [Cache.Get] it touches nothing: the LRU ordering
// is unchanged and an expired entry is left in place, so a caller deciding
// whether to force a refresh does not destroy the change-detection state that
// refresh is about to use.
func (c *Cache[V]) PeekFresh(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || e.negative || !c.clock.Now().Before(e.expiry) {
		var zero V
		return zero, false
	}
	return e.value, true
}

// Put stores a positive value using the configured positive TTL.
func (c *Cache[V]) Put(key string, value V) {
	c.putPositive(key, value, 0, c.storeMark())
}

// Delete removes key from both the map and LRU list.
func (c *Cache[V]) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleteLocked(key)
}

// Len returns the number of retained positive and negative entries after
// pruning all expired entries.
func (c *Cache[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(c.clock.Now())
	return len(c.entries)
}

func (c *Cache[V]) getFresh(key string) probeResult[V] {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || !c.clock.Now().Before(e.expiry) {
		return probeResult[V]{}
	}
	c.lru.MoveToFront(e.element)
	return probeResult[V]{value: e.value, err: e.err, ok: true}
}

func (c *Cache[V]) removeExpired(key string) staleResult[V] {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || c.clock.Now().Before(e.expiry) {
		return staleResult[V]{}
	}
	hasStale := !e.negative || e.hasStale
	c.deleteEntryLocked(e)
	return staleResult[V]{value: e.value, ok: hasStale}
}

// peek returns the value currently stored under key without touching the LRU
// ordering and without removing anything. The boolean reports whether the entry
// carries a usable prior value: a positive entry always does, a negative entry
// only when it retained the value it replaced.
func (c *Cache[V]) peek(key string) staleResult[V] {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return staleResult[V]{}
	}
	return staleResult[V]{value: e.value, ok: !e.negative || e.hasStale}
}

// putPositive stores value under the loader's TTL, bounded by [Config.TTL].
// The clamp is deliberately here rather than only at the call site: the TTL a
// [TTLLoader] returns is derived from a remote, client-controlled document, and
// a protocol layer that forgot to bound it would otherwise let that document
// choose how long the cache retains it.
func (c *Cache[V]) putPositive(key string, value V, ttl time.Duration, began uint64) {
	if c.negativeOnly {
		return
	}
	if ttl <= 0 || ttl > c.ttl {
		ttl = c.ttl
	}
	c.put(key, value, nil, false, false, ttl, began)
}

func (c *Cache[V]) putNegative(key string, err error, stale V, hasStale bool, began uint64) {
	c.put(key, stale, panicsafe.Unlogged(err), true, hasStale, c.negativeTTL, began)
}

// storeMark returns the mark a load takes before it starts; see [Cache.put].
func (c *Cache[V]) storeMark() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stores
}

// put stores the outcome of a load begun at mark began. Two loads of one key
// can overlap, so an unexpired value stored since began stays, and a failure
// never replaces an unexpired value.
func (c *Cache[V]) put(key string, value V, err error, negative, hasStale bool, ttl time.Duration, began uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if e, ok := c.entries[key]; ok && !e.negative && now.Before(e.expiry) && (negative || e.stored > began) {
		return
	}
	c.pruneExpiredLocked(now)
	c.deleteLocked(key)
	for len(c.entries) >= c.maxEntries {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		c.deleteEntryLocked(oldest.Value.(*entry[V]))
	}
	e := &entry[V]{
		key:      key,
		value:    value,
		err:      err,
		negative: negative,
		hasStale: hasStale,
		expiry:   now.Add(ttl),
	}
	if !negative {
		c.stores++
		e.stored = c.stores
	}
	e.element = c.lru.PushFront(e)
	c.entries[key] = e
}

// cacheableError reports whether a load failure is retained. A cancellation
// is not: it says nothing about the upstream. A deadline is: loaders run
// detached from their callers ([detach]), so the only deadline that can
// expire is the loader's own, and a peer that never answers would otherwise
// cost a socket and a full timeout on every request naming it.
func (c *Cache[V]) cacheableError(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	return c.shouldCacheError == nil || c.shouldCacheError(err)
}

func (c *Cache[V]) pruneExpiredLocked(now time.Time) {
	for key, e := range c.entries {
		if !now.Before(e.expiry) {
			c.deleteLocked(key)
		}
	}
}

func (c *Cache[V]) deleteLocked(key string) {
	if e, ok := c.entries[key]; ok {
		c.deleteEntryLocked(e)
	}
}

func (c *Cache[V]) deleteEntryLocked(e *entry[V]) {
	delete(c.entries, e.key)
	c.lru.Remove(e.element)
}
