package oauth2

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

// DefaultDiscoveryTTL bounds the lifetime of the direct client’s cached metadata.
const DefaultDiscoveryTTL = time.Hour

// DefaultDiscoveryCacheMaxEntries is the number of issuers a
// MemoryDiscoveryCache keeps by default.
const DefaultDiscoveryCacheMaxEntries = 100

// DiscoveryNeverExpires explicitly selects an unlimited discovery lifetime.
const DiscoveryNeverExpires time.Duration = -1

// DiscoveryEntry holds the issuer metadata document and its cache deadline.
type DiscoveryEntry struct {
	Metadata     json.RawMessage
	ExpiresAt    time.Time
	NeverExpires bool
}

// DiscoveryLoader fetches an issuer's metadata document.
type DiscoveryLoader func(context.Context) (json.RawMessage, error)

// DiscoveryCache caches a discovery document keyed by issuer.
type DiscoveryCache interface {
	Resolve(context.Context, string, DiscoveryLoader) (DiscoveryEntry, error)
}

// cacheEntry is a cached document with when its bytes were fetched from the
// issuer and when this cache last stored it; a kept key set has an old
// fetchedAt and a new loadedAt.
type cacheEntry struct {
	DiscoveryEntry
	fetchedAt, loadedAt time.Time
	// Immutable and shared only with copies of the same JWKS document.
	verificationKeys []verificationKey
}

type cachedIssuer struct {
	key   string
	entry cacheEntry
}
type discoveryLoad struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	entry   cacheEntry
	err     error
}

// MemoryDiscoveryCache shares in-flight results and evicts least-recently-used entries.
type MemoryDiscoveryCache struct {
	now     Clock
	ttl     time.Duration
	limit   int
	mu      sync.Mutex
	cached  map[string]*list.Element
	recent  list.List
	pending map[string]*discoveryLoad
}

// NewMemoryDiscoveryCache constructs a cache. The reference defaults are
// time.Hour and 100 entries. A zero TTL or capacity disables retained results.
func NewMemoryDiscoveryCache(now Clock, ttl time.Duration, capacity int) *MemoryDiscoveryCache {
	if now == nil || ttl < 0 && ttl != DiscoveryNeverExpires || capacity < 0 {
		panic("oauth2: invalid discovery cache configuration")
	}
	return &MemoryDiscoveryCache{now: now, ttl: ttl, limit: capacity, cached: make(map[string]*list.Element), pending: make(map[string]*discoveryLoad)}
}

func copyEntry(entry cacheEntry) cacheEntry {
	entry.Metadata = bytes.Clone(entry.Metadata)
	return entry
}

// Resolve loads once for overlapping callers. Cancelling the last waiter
// abandons the load. Each caller owns the bytes in its returned document.
func (c *MemoryDiscoveryCache) Resolve(ctx context.Context, issuer string, load DiscoveryLoader) (DiscoveryEntry, error) {
	entry, err := c.resolveEntry(ctx, issuer, func(ctx context.Context) (cacheEntry, error) {
		doc, err := load(ctx)
		if err != nil {
			return cacheEntry{}, err
		}
		return c.fetchedEntry(doc), nil
	})
	return entry.DiscoveryEntry, err
}

func (c *MemoryDiscoveryCache) fetchedEntry(doc json.RawMessage) cacheEntry {
	now := c.now()
	entry := cacheEntry{DiscoveryEntry: DiscoveryEntry{Metadata: doc, NeverExpires: c.ttl == DiscoveryNeverExpires}, fetchedAt: now, loadedAt: now}
	if !entry.NeverExpires {
		entry.ExpiresAt = now.Add(c.ttl)
	}
	return entry
}

// Clear drops cached documents. Existing callers still share and publish an in-flight load.
func (c *MemoryDiscoveryCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.cached)
	c.recent.Init()
}

func (e DiscoveryEntry) fresh(now time.Time) bool { return e.NeverExpires || now.Before(e.ExpiresAt) }

func (c *MemoryDiscoveryCache) resolveEntry(ctx context.Context, issuer string, load func(context.Context) (cacheEntry, error)) (cacheEntry, error) {
	if err := ctx.Err(); err != nil {
		return cacheEntry{}, err
	}
	key := strings.TrimRight(issuer, "/")
	c.mu.Lock()
	if el := c.cached[key]; el != nil {
		item := el.Value.(cachedIssuer)
		if item.entry.fresh(c.now()) {
			c.recent.MoveToFront(el)
			c.mu.Unlock()
			return copyEntry(item.entry), nil
		}
		c.recent.Remove(el)
		delete(c.cached, key)
	}
	f := c.pending[key]
	if f == nil {
		work, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &discoveryLoad{done: make(chan struct{}), cancel: cancel}
		c.pending[key] = f
		go c.fetch(work, key, f, load)
	}
	f.waiters++
	c.mu.Unlock()
	select {
	case <-f.done:
		return copyEntry(f.entry), f.err
	case <-ctx.Done():
		c.mu.Lock()
		f.waiters--
		if f.waiters == 0 && c.pending[key] == f {
			delete(c.pending, key)
			f.cancel()
		}
		c.mu.Unlock()
		return cacheEntry{}, ctx.Err()
	}
}

// loadedWithin reports whether the observed document was stored less than d ago.
func (c *MemoryDiscoveryCache) loadedWithin(issuer string, observed cacheEntry, d time.Duration) bool {
	if observed.NeverExpires || c.ttl <= 0 {
		return false
	}
	return c.now().Sub(observed.loadedAt) < d
}

// forget removes only the observed document so a concurrent refresh is retained.
func (c *MemoryDiscoveryCache) forget(issuer string, observed cacheEntry) {
	key := strings.TrimRight(issuer, "/")
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.cached[key]; el != nil {
		item := el.Value.(cachedIssuer)
		if item.entry.ExpiresAt.Equal(observed.ExpiresAt) && bytes.Equal(item.entry.Metadata, observed.Metadata) {
			c.recent.Remove(el)
			delete(c.cached, key)
		}
	}
}

func (c *MemoryDiscoveryCache) fetch(ctx context.Context, key string, f *discoveryLoad, load func(context.Context) (cacheEntry, error)) {
	defer f.cancel()
	entry, err := load(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(f.done)
	f.err = err
	if c.pending[key] != f {
		return
	}
	delete(c.pending, key)
	if err != nil {
		return
	}
	f.entry = copyEntry(entry)
	now := c.now()
	if c.limit == 0 || !f.entry.fresh(now) {
		return
	}
	if c.recent.Len() >= c.limit {
		for key, el := range c.cached {
			if !el.Value.(cachedIssuer).entry.fresh(now) {
				c.recent.Remove(el)
				delete(c.cached, key)
			}
		}
	}
	c.cached[key] = c.recent.PushFront(cachedIssuer{key, f.entry})
	if c.recent.Len() > c.limit {
		last := c.recent.Back()
		delete(c.cached, last.Value.(cachedIssuer).key)
		c.recent.Remove(last)
	}
}
