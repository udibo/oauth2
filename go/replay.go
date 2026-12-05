package oauth2

import (
	"context"
	"sync"
	"time"
)

// DPoPReplayStore atomically spends a proof key until its expiry.
type DPoPReplayStore interface {
	Spend(ctx context.Context, key string, expiresAt time.Time) (bool, error)
}

// MemoryDPoPReplayStore is a replay store shared by handlers in one process.
type MemoryDPoPReplayStore struct {
	mu        sync.Mutex
	now       Clock
	spent     map[string]int64
	nextPrune time.Time
}

// NewMemoryDPoPReplayStore constructs an empty store using the supplied clock.
func NewMemoryDPoPReplayStore(now Clock) *MemoryDPoPReplayStore {
	if now == nil {
		panic("oauth2: nil replay store clock")
	}
	return &MemoryDPoPReplayStore{now: now, spent: make(map[string]int64)}
}

// Spend returns false when a previous spend of this key is still live.
func (s *MemoryDPoPReplayStore) Spend(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	now := s.now()
	ms := now.UnixMilli()
	if !now.Before(s.nextPrune) {
		for k, until := range s.spent {
			if until <= ms {
				delete(s.spent, k)
			}
		}
		s.nextPrune = now.Add(time.Second)
	}
	if until, found := s.spent[key]; found && until > ms {
		return false, nil
	}
	s.spent[key] = expiresAt.UnixMilli()
	return true, nil
}
