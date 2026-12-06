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
const DefaultDiscoveryCacheMaxEntries = 100

// DiscoveryEntry holds the issuer metadata document and its cache deadline.
type DiscoveryEntry struct {
	Metadata  json.RawMessage
	ExpiresAt time.Time
}

type DiscoveryLoader func(context.Context) (json.RawMessage, error)

// DiscoveryCache caches a discovery document keyed by issuer.
type DiscoveryCache interface {
	Resolve(context.Context, string, DiscoveryLoader) (DiscoveryEntry, error)
}

type cachedIssuer struct {
	key   string
	entry DiscoveryEntry
}
type discoveryLoad struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	entry   DiscoveryEntry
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
	if now == nil || ttl < 0 || capacity < 0 {
		panic("oauth2: invalid discovery cache configuration")
	}
	return &MemoryDiscoveryCache{now: now, ttl: ttl, limit: capacity, cached: make(map[string]*list.Element), pending: make(map[string]*discoveryLoad)}
}

func copyEntry(entry DiscoveryEntry) DiscoveryEntry {
	entry.Metadata = bytes.Clone(entry.Metadata)
	return entry
}

// Resolve loads once for overlapping callers. Cancelling the last waiter
// abandons the load. Each caller owns the bytes in its returned document.
func (c *MemoryDiscoveryCache) Resolve(ctx context.Context, issuer string, load DiscoveryLoader) (DiscoveryEntry, error) {
	if err := ctx.Err(); err != nil {
		return DiscoveryEntry{}, err
	}
	key := strings.TrimRight(issuer, "/")
	c.mu.Lock()
	if el := c.cached[key]; el != nil {
		item := el.Value.(cachedIssuer)
		if c.now().Before(item.entry.ExpiresAt) {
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
		return DiscoveryEntry{}, ctx.Err()
	}
}

// forget removes only the observed document so a concurrent refresh is retained.
func (c *MemoryDiscoveryCache) forget(issuer string, observed DiscoveryEntry) {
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

func (c *MemoryDiscoveryCache) fetch(ctx context.Context, key string, f *discoveryLoad, load DiscoveryLoader) {
	defer f.cancel()
	doc, err := load(ctx)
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
	f.entry = DiscoveryEntry{bytes.Clone(doc), c.now().Add(c.ttl)}
	if c.limit == 0 || c.ttl == 0 {
		return
	}
	c.cached[key] = c.recent.PushFront(cachedIssuer{key, f.entry})
	if c.recent.Len() > c.limit {
		last := c.recent.Back()
		delete(c.cached, last.Value.(cachedIssuer).key)
		c.recent.Remove(last)
	}
}
