package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"sync"
)

// MemoryMFAStore is a process-local adapter for development and tests.
type MemoryMFAStore struct {
	mu       sync.Mutex
	records  map[string]TOTPRecord
	recovery map[string][]string
}

func NewMemoryMFAStore() *MemoryMFAStore {
	return &MemoryMFAStore{records: map[string]TOTPRecord{}, recovery: map[string][]string{}}
}
func (s *MemoryMFAStore) GetTOTP(ctx context.Context, user string) (*TOTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, ok := s.records[user]
	if !ok {
		return nil, nil
	}
	return &r, nil
}
func (s *MemoryMFAStore) SetPendingTOTP(ctx context.Context, user, secret string) error {
	if user == "" || secret == "" {
		return errors.New("missing user or pending secret")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	r, ok := s.records[user]
	if !ok {
		r.LastStep = -1
	}
	r.Pending = secret
	s.records[user] = r
	return nil
}
func (s *MemoryMFAStore) ActivateTOTP(ctx context.Context, user, secret string, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r, ok := s.records[user]
	if !ok || step < 0 || secret == "" || subtle.ConstantTimeCompare([]byte(r.Pending), []byte(secret)) != 1 {
		return false, nil
	}
	s.records[user] = TOTPRecord{Secret: secret, LastStep: step}
	return true, nil
}
func (s *MemoryMFAStore) AdvanceTOTP(ctx context.Context, user, secret string, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r, ok := s.records[user]
	if !ok || secret == "" || subtle.ConstantTimeCompare([]byte(r.Secret), []byte(secret)) != 1 || step <= r.LastStep {
		return false, nil
	}
	r.LastStep = step
	s.records[user] = r
	return true, nil
}
func (s *MemoryMFAStore) ClearTOTP(ctx context.Context, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.records, user)
	return nil
}
func (s *MemoryMFAStore) RecoveryHashes(ctx context.Context, user string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return slices.Clone(s.recovery[user]), nil
}
func (s *MemoryMFAStore) SetRecoveryHashes(ctx context.Context, user string, hashes []string) error {
	if user == "" {
		return errors.New("missing recovery user")
	}
	// Reject duplicates, which would allow reusing a supposedly single-use code.
	seen := map[string]bool{}
	for _, h := range hashes {
		if h == "" || seen[h] {
			return errors.New("missing or repeated recovery hash")
		}
		seen[h] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(hashes) == 0 {
		delete(s.recovery, user)
	} else {
		s.recovery[user] = slices.Clone(hashes)
	}
	return nil
}
func (s *MemoryMFAStore) ConsumeRecoveryHash(ctx context.Context, user, hash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	list := s.recovery[user]
	found := -1
	for i, h := range list {
		if subtle.ConstantTimeCompare([]byte(h), []byte(hash)) == 1 {
			found = i
		}
	}
	if found < 0 {
		return false, nil
	}
	s.recovery[user] = slices.Delete(list, found, found+1)
	return true, nil
}
