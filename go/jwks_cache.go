package oauth2

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"
)

const (
	jwksMaxAge     = 10 * time.Minute
	jwksFirstRetry = time.Second
)

var errNoIssuerKeys = errors.New("issuer JWKS has no keys")

// Immutable once published.
type verificationKeySet struct{ keys []verificationKey }

type verificationKeyCache struct {
	clock Clock
	fetch func(context.Context) ([]verificationKey, error)

	mu                  sync.Mutex
	held                *verificationKeySet
	fetchedAt           time.Time
	nextFetchAt         time.Time
	fullIntervalEndsAt  time.Time
	failuresWithoutKeys int
	lastErr             error
	inFlight            chan struct{}
}

// resolve returns the held keys, refreshing them first when they are due. A
// caller waits only when it starts the refresh, when no keys are held, or when
// refetch asks for keys newer than the ones it has seen.
func (c *verificationKeyCache) resolve(ctx context.Context, refetch bool) (*verificationKeySet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	now := c.now()
	c.dropStale(now)
	if c.held != nil && !refetch && (c.inFlight != nil || now.Sub(c.fetchedAt) <= jwksMaxAge) {
		defer c.mu.Unlock()
		return c.held, nil
	}
	if c.inFlight == nil {
		if now.Before(c.nextFetchAt) {
			defer c.mu.Unlock()
			return c.current()
		}
		c.inFlight = make(chan struct{})
		go c.refresh(context.WithoutCancel(ctx), now, c.inFlight)
	}
	done := c.inFlight
	c.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropStale(c.now())
	return c.current()
}

// now drops the monotonic reading, which stops while a machine is suspended,
// and re-bases every recorded time that a clock set back left in the future.
func (c *verificationKeyCache) now() time.Time {
	now := c.clock().Round(0)
	if now.Before(c.fetchedAt) {
		c.fetchedAt = now
	}
	if c.nextFetchAt.Sub(now) > unknownKeyRefetchInterval {
		c.nextFetchAt, c.failuresWithoutKeys = now.Add(unknownKeyRefetchInterval), 0
	}
	return now
}

func (c *verificationKeyCache) dropStale(now time.Time) {
	if now.Sub(c.fetchedAt) > jwksMaxStale {
		c.held = nil
	}
}

func (c *verificationKeyCache) current() (*verificationKeySet, error) {
	if c.held == nil {
		return nil, fmt.Errorf("no issuer keys are held and the last fetch failed: %w", c.lastErr)
	}
	return c.held, nil
}

func (c *verificationKeyCache) refresh(ctx context.Context, startedAt time.Time, done chan struct{}) {
	keys, err := c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(done)
	c.inFlight = nil
	now := c.now()
	c.lastErr = err
	if err != nil && !errors.Is(err, errNoIssuerKeys) {
		c.scheduleRetry(startedAt, now)
		return
	}
	c.held = nil
	if err == nil {
		c.held = &verificationKeySet{keys}
	}
	c.fetchedAt = now
	c.failuresWithoutKeys = 0
	c.nextFetchAt = now.Add(unknownKeyRefetchInterval)
}

func (c *verificationKeyCache) scheduleRetry(startedAt, now time.Time) {
	if c.failuresWithoutKeys == 0 || !startedAt.Before(c.fullIntervalEndsAt) {
		c.fullIntervalEndsAt = now.Add(unknownKeyRefetchInterval)
	}
	c.nextFetchAt = c.fullIntervalEndsAt
	if c.held != nil {
		return
	}
	backoff := jwksFirstRetry << c.failuresWithoutKeys
	if backoff >= unknownKeyRefetchInterval {
		return
	}
	c.failuresWithoutKeys++
	jittered := time.Duration(float64(backoff) * (1 - rand.Float64()/4))
	if retry := now.Add(jittered); retry.Before(c.nextFetchAt) {
		c.nextFetchAt = retry
	}
}
