package oauth2

import (
	"context"
	"errors"
	"sync"
	"time"
)

const authRequestLifetime = 10 * time.Minute

// AuthRequestStorage persists pending authorizations. Take must return and
// delete a record atomically across all workers. Unknown keys return nil.
// Clear on a shared store prunes expired records and preserves live sign-ins.
type AuthRequestStorage interface {
	Set(context.Context, string, AuthRequestRecord) error
	Get(context.Context, string) (*AuthRequestRecord, error)
	Take(context.Context, string) (*AuthRequestRecord, error)
	Delete(context.Context, string) error
	Clear(context.Context) error
}

// MemoryAuthRequestStorage is a bounded, process-local store with scoped Clear.
type MemoryAuthRequestStorage struct {
	mu       sync.Mutex
	now      Clock
	capacity int
	rows     map[string]AuthRequestRecord
}

func NewMemoryAuthRequestStorage(now Clock, capacity int) (*MemoryAuthRequestStorage, error) {
	if now == nil || capacity < 1 {
		return nil, errors.New("clock and positive authorization request capacity required")
	}
	return &MemoryAuthRequestStorage{now: now, capacity: capacity, rows: make(map[string]AuthRequestRecord)}, nil
}

// Expiry returns the recorded deadline. Older records use ten minutes after creation.
func (r AuthRequestRecord) Expiry() time.Time {
	if r.ExpiresAt != nil {
		return time.UnixMilli(*r.ExpiresAt)
	}
	return time.UnixMilli(r.CreatedAt).Add(authRequestLifetime)
}

func (r AuthRequestRecord) live(now time.Time) bool {
	created := time.UnixMilli(r.CreatedAt)
	return !now.Before(created) && now.Before(r.Expiry())
}

func (r AuthRequestRecord) clone() AuthRequestRecord {
	r.ExpiresAt = copyPtr(r.ExpiresAt)
	if r.RequireIssuer != nil {
		r.RequireIssuer = new(*r.RequireIssuer)
	}
	return r
}

func (s *MemoryAuthRequestStorage) prune(now time.Time) {
	for key, row := range s.rows {
		if !row.live(now) {
			delete(s.rows, key)
		}
	}
}

func (s *MemoryAuthRequestStorage) Set(ctx context.Context, key string, row AuthRequestRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if key == "" {
		return errors.New("empty authorization request key")
	}
	if _, exists := s.rows[key]; !exists && len(s.rows) >= s.capacity {
		s.prune(s.now())
		if len(s.rows) >= s.capacity {
			return errors.New("authorization request store is full")
		}
	}
	s.rows[key] = row.clone()
	return nil
}
func (s *MemoryAuthRequestStorage) read(ctx context.Context, key string, take bool) (*AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, ok := s.rows[key]
	if !ok {
		return nil, nil
	}
	if !r.live(s.now()) {
		delete(s.rows, key)
		return nil, nil
	}
	if take {
		delete(s.rows, key)
	}
	result := r.clone()
	return &result, nil
}
func (s *MemoryAuthRequestStorage) Get(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.read(ctx, key, false)
}
func (s *MemoryAuthRequestStorage) Take(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.read(ctx, key, true)
}
func (s *MemoryAuthRequestStorage) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.rows, key)
	return nil
}
func (s *MemoryAuthRequestStorage) Clear(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.prune(s.now())
	return nil
}
