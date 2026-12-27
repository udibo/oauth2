package identity

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"sync"
	"time"
)

// RateBucket is the post-increment count and fixed end of a window.
type RateBucket struct {
	Count   int
	ResetAt time.Time
}

// RateLimitStore counts attempts in fixed windows. Increment must be atomic.
type RateLimitStore interface {
	Increment(ctx context.Context, key string, window time.Duration, now time.Time) (RateBucket, error)
	Reset(ctx context.Context, key string) error
}

// RateLimitResult reports whether an attempt is allowed and when the window
// resets.
type RateLimitResult struct {
	Allowed    bool
	Remaining  int
	ResetAt    time.Time
	RetryAfter time.Duration
}

// DefaultRateLimiter allows Limit attempts per key in each Window.
type DefaultRateLimiter struct {
	Store RateLimitStore
	Clock func() time.Time
	// Zero values select ten attempts per fifteen minutes.
	Limit  int
	Window time.Duration
}

// Check counts one attempt for key and reports whether it is allowed.
func (l DefaultRateLimiter) Check(ctx context.Context, key string) (RateLimitResult, error) {
	if l.Store == nil || l.Clock == nil || l.Limit < 0 || l.Window < 0 {
		return RateLimitResult{}, errors.New("invalid rate limiter configuration")
	}
	if l.Limit == 0 {
		l.Limit = 10
	}
	if l.Window == 0 {
		l.Window = 15 * time.Minute
	}
	now := l.Clock()
	b, err := l.Store.Increment(ctx, key, l.Window, now)
	if err != nil {
		return RateLimitResult{}, err
	}
	if b.Count < 1 || !b.ResetAt.After(now) {
		return RateLimitResult{}, errors.New("rate store returned an invalid window")
	}
	r := RateLimitResult{Allowed: b.Count <= l.Limit, Remaining: max(0, l.Limit-b.Count), ResetAt: b.ResetAt}
	if !r.Allowed {
		r.RetryAfter = b.ResetAt.Sub(now)
	}
	return r, nil
}

// Require admits one attempt or returns a rate_limited AccountError. A
// storage failure also denies admission; callers can inspect the wrapped cause.
func (l DefaultRateLimiter) Require(ctx context.Context, key string) error {
	r, err := l.Check(ctx, key)
	if err != nil {
		return &AccountError{Code: "rate_limited", Cause: err}
	}
	if !r.Allowed {
		return &AccountError{Code: "rate_limited", RetryAfter: r.RetryAfter}
	}
	return nil
}

// MemoryRateLimitStore is a process-local RateLimitStore for one instance in
// development and tests.
type MemoryRateLimitStore struct {
	mu      sync.Mutex
	buckets map[string]RateBucket
	writes  int
}

// NewMemoryRateLimitStore returns an empty store.
func NewMemoryRateLimitStore() *MemoryRateLimitStore {
	return &MemoryRateLimitStore{buckets: make(map[string]RateBucket)}
}

// Increment counts one attempt in key's current window.
func (s *MemoryRateLimitStore) Increment(ctx context.Context, key string, window time.Duration, now time.Time) (RateBucket, error) {
	if window <= 0 {
		return RateBucket{}, errors.New("rate limit window must be positive")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RateBucket{}, err
	}
	b := s.buckets[key]
	if b.Count == 0 || !now.Before(b.ResetAt) {
		b = RateBucket{ResetAt: now.Add(window)}
	}
	if b.Count < math.MaxInt {
		b.Count++
	}
	s.buckets[key] = b
	s.writes++
	if s.writes >= 1000 || len(s.buckets) > 10000 {
		s.writes = 0
		for k, row := range s.buckets {
			if !now.Before(row.ResetAt) {
				delete(s.buckets, k)
			}
		}
	}
	if len(s.buckets) > 10000 {
		keys := make([]string, 0, len(s.buckets))
		for k := range s.buckets {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int {
			x, y := s.buckets[a], s.buckets[b]
			if c := cmp.Compare(x.Count, y.Count); c != 0 {
				return c
			}
			return x.ResetAt.Compare(y.ResetAt)
		})
		for _, k := range keys[:len(keys)-9000] {
			delete(s.buckets, k)
		}
	}
	return b, nil
}

// Len reports how many windows the store holds, lapsed ones not yet swept
// included.
func (s *MemoryRateLimitStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buckets)
}

// Reset clears the window for key.
func (s *MemoryRateLimitStore) Reset(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.buckets, key)
	return nil
}

// Reset clears a successful user's accumulated attempts.
func (l DefaultRateLimiter) Reset(ctx context.Context, key string) error {
	if l.Store == nil {
		return errors.New("missing rate-limit store")
	}
	return l.Store.Reset(ctx, key)
}
