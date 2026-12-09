package oauthtest

import (
	"errors"
	"sync"
	"time"
)

// ManualClock can be shared by clients, services and stores. Pass clock.Now
// wherever an oauth2.Clock is required. Its zero value starts at time.Time{}.
type ManualClock struct {
	mu  sync.RWMutex
	now time.Time
}

// NewManualClock returns a clock stopped at start.
func NewManualClock(start time.Time) *ManualClock { return &ManualClock{now: start} }

// Now returns the clock's current time.
func (c *ManualClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

// Set can move time backwards to test clock corrections.
func (c *ManualClock) Set(value time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = value
}

// Advance moves time forward by d. A negative duration leaves the clock unchanged.
func (c *ManualClock) Advance(d time.Duration) error {
	if d < 0 {
		return errors.New("manual clock advance must be nonnegative")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return nil
}
