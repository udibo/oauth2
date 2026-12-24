package oauth2

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// MaxIntrospectionCacheTTL is the longest IntrospectionTokenReader.CacheTTL.
const MaxIntrospectionCacheTTL = 5 * time.Minute

// DefaultIntrospectionCacheMaxEntries is the number of active answers an
// IntrospectionTokenReader keeps unless CacheMaxEntries is set.
const DefaultIntrospectionCacheMaxEntries = 10_000

type introspectionAnswer struct {
	key     [sha256.Size]byte
	claims  map[string]json.RawMessage
	started time.Time
	wall    time.Time
	expires *time.Time
}

type introspectionCache struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*list.Element
	order   list.List
}

func cloneClaims(claims map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(claims))
	for name, value := range claims {
		out[name] = bytes.Clone(value)
	}
	return out
}

func (c *introspectionCache) get(key [sha256.Size]byte, started, wall time.Time, ttl time.Duration) map[string]json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	element := c.entries[key]
	if element == nil {
		return nil
	}
	answer := element.Value.(*introspectionAnswer)
	if started.Sub(answer.started) >= ttl || wall.Sub(answer.wall) >= ttl || StoredExpired(wall, answer.expires, 0) {
		c.order.Remove(element)
		delete(c.entries, key)
		return nil
	}
	return cloneClaims(answer.claims)
}

func (c *introspectionCache) put(answer *introspectionAnswer, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[[sha256.Size]byte]*list.Element)
	}
	if element := c.entries[answer.key]; element != nil {
		c.order.Remove(element)
	}
	c.entries[answer.key] = c.order.PushBack(answer)
	for c.order.Len() > limit {
		oldest := c.order.Front()
		delete(c.entries, oldest.Value.(*introspectionAnswer).key)
		c.order.Remove(oldest)
	}
}

func (r *IntrospectionTokenReader) cached(access string, fetch func() (map[string]json.RawMessage, error)) (map[string]json.RawMessage, error) {
	if r.CacheTTL == 0 {
		return fetch()
	}
	key := sha256.Sum256([]byte(access))
	started, wall := time.Now(), r.Client.options.Clock().Round(0)
	if claims := r.cache.get(key, started, wall, r.CacheTTL); claims != nil {
		return claims, nil
	}
	claims, err := fetch()
	if err != nil || !bytes.Equal(claims["active"], []byte("true")) {
		return claims, err
	}
	answer := &introspectionAnswer{key: key, started: started, wall: wall}
	if raw := claims["exp"]; raw != nil {
		expires, ok := numericDate(raw)
		if !ok || StoredExpired(r.Client.options.Clock(), &expires, 0) {
			return claims, nil
		}
		answer.expires = &expires
	}
	answer.claims = cloneClaims(claims)
	limit := r.CacheMaxEntries
	if limit == 0 {
		limit = DefaultIntrospectionCacheMaxEntries
	}
	r.cache.put(answer, limit)
	return claims, nil
}

func (r *IntrospectionTokenReader) checkCacheLimits() error {
	if r.CacheTTL < 0 || r.CacheTTL > MaxIntrospectionCacheTTL || r.CacheMaxEntries < 0 {
		return errors.New("introspection cache lifetime must be at most five minutes, with a nonnegative entry limit")
	}
	return nil
}
